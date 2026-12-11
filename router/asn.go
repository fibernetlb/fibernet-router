package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ASNMatch struct {
	SourceAddressLists              []string `json:"sourceAddressLists,omitempty"`
	DestinationAddressLists         []string `json:"destinationAddressLists,omitempty"`
	SourceExcludedAddressLists      []string `json:"sourceExcludedAddressLists,omitempty"`
	DestinationExcludedAddressLists []string `json:"destinationExcludedAddressLists,omitempty"`
	SourceExcludedSubnets           []string `json:"sourceExcludedSubnets,omitempty"`
	DestinationExcludedSubnets      []string `json:"destinationExcludedSubnets,omitempty"`
	ItemNotes

	// Static subnets survive refresh independently, including overlaps with ASN data.
	SourceStaticSubnets      []string `json:"sourceStaticSubnets,omitempty"`
	DestinationStaticSubnets []string `json:"destinationStaticSubnets,omitempty"`
	SourceASNPrefixes        []string `json:"sourceASNPrefixes,omitempty"`
	DestinationASNPrefixes   []string `json:"destinationASNPrefixes,omitempty"`
	SourceASNs               []uint32 `json:"sourceASNs,omitempty"`
	DestinationASNs          []uint32 `json:"destinationASNs,omitempty"`
	SourceASNResolvedAt      string   `json:"sourceASNResolvedAt,omitempty"`
	DestinationASNResolvedAt string   `json:"destinationASNResolvedAt,omitempty"`
}

func validateASNList(list []uint32) error {
	if len(list) > 16 {
		return errors.New("at most 16 ASNs per side")
	}
	seen := map[uint32]bool{}
	for _, asn := range list {
		if asn == 0 || asn == 4294967295 || seen[asn] {
			return errors.New("ASNs must be unique numbers 1–4294967294")
		}
		seen[asn] = true
	}
	return nil
}
func validateASNMatch(m ASNMatch) error {
	if err := validateSubnetExclusions(m); err != nil {
		return err
	}
	for _, rows := range [][]string{m.SourceStaticSubnets, m.DestinationStaticSubnets, m.SourceASNPrefixes, m.DestinationASNPrefixes} {
		if len(rows) > 8192 {
			return errors.New("at most 8,192 static or ASN subnets per side")
		}
		for _, text := range rows {
			p, e := netip.ParsePrefix(text)
			if e != nil || !p.Addr().Is4() || p != p.Masked() {
				return errors.New("static and ASN snapshots require canonical IPv4 subnets")
			}
		}
	}
	for _, side := range []struct {
		asns []uint32
		at   string
	}{{m.SourceASNs, m.SourceASNResolvedAt}, {m.DestinationASNs, m.DestinationASNResolvedAt}} {
		if err := validateASNList(side.asns); err != nil {
			return err
		}
		if len(side.asns) > 0 {
			at, err := time.Parse(time.RFC3339, side.at)
			if err != nil || at.After(time.Now().Add(5*time.Minute)) {
				return errors.New("resolve the source/destination ASNs before saving the rule")
			}
		} else if side.at != "" {
			return errors.New("ASN resolution timestamp requires an ASN list")
		}
	}
	return nil
}

type ASNPrefixResult struct {
	ASN       uint32    `json:"asn"`
	Prefixes  []string  `json:"prefixes"`
	FetchedAt time.Time `json:"fetchedAt"`
	DataAt    time.Time `json:"dataAt"`
	Provider  string    `json:"provider"`
	Cached    bool      `json:"cached"`
}

// Canonicalize IPv4 ranges without probing every possible ancestor for each
// entry. Compact numeric sort keys also avoid repeated wide netip comparisons.
func canonicalASNPrefixesUncached(rows []string) ([]string, error) {
	keys := make([]uint64, 0, len(rows))
	for _, text := range rows {
		p, err := netip.ParsePrefix(text)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
			return nil, errors.New("ASN provider returned an invalid IPv4 prefix")
		}
		p = p.Masked()
		a := p.Addr().As4()
		address := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		keys = append(keys, uint64(address)<<6|uint64(p.Bits()))
	}
	slices.Sort(keys)
	kept := keys[:0]
	var end uint32
	for _, key := range keys {
		address, bits := uint32(key>>6), uint(key&63)
		if len(kept) > 0 && address <= end {
			continue
		}
		end = address | (^uint32(0) >> bits)
		// Re-key retained ranges in the original prefix-length/address output order.
		kept = append(kept, uint64(bits)<<32|uint64(address))
	}
	if len(kept) > 8192 {
		return nil, errors.New("resolved ASN list exceeds 8,192 IPv4 subnets; use fewer ASNs")
	}
	slices.Sort(kept)
	out := make([]string, 0, len(kept))
	for _, key := range kept {
		a := uint32(key)
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}), int(key>>32))
		out = append(out, p.String())
	}
	return out, nil
}

var asnHTTPClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, MaxIdleConns: 4, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp4", address)
}}}

func parseASNTime(value string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05", value)
}
func fetchASNPrefixes(ctx context.Context, asn uint32) (ASNPrefixResult, error) {
	result := ASNPrefixResult{ASN: asn, Provider: "RIPEstat"}
	url := "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS" + strconv.FormatUint(uint64(asn), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return result, err
	}
	req.Header.Set("User-Agent", "FIBER-net-lb/1.0")
	response, err := asnHTTPClient.Do(req)
	if err != nil {
		return result, fmt.Errorf("AS%d lookup failed: %w", asn, err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return result, fmt.Errorf("AS%d provider returned HTTP %d", asn, response.StatusCode)
	}
	var doc struct {
		Status string `json:"status"`
		Data   struct {
			Resource string `json:"resource"`
			End      string `json:"query_endtime"`
			Prefixes []struct {
				Prefix    string `json:"prefix"`
				Timelines []struct {
					End string `json:"endtime"`
				} `json:"timelines"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (16<<20)+1))
	if err != nil || len(raw) > 16<<20 {
		return result, errors.New("ASN provider response exceeds safe size")
	}
	if err = json.Unmarshal(raw, &doc); err != nil || doc.Status != "ok" || strings.TrimPrefix(strings.ToUpper(doc.Data.Resource), "AS") != strconv.FormatUint(uint64(asn), 10) {
		return result, errors.New("invalid ASN provider response")
	}
	result.DataAt, err = parseASNTime(doc.Data.End)
	if err != nil {
		return result, errors.New("ASN provider response has no valid snapshot time")
	}
	if time.Since(result.DataAt) > 48*time.Hour || result.DataAt.After(time.Now().Add(5*time.Minute)) {
		return result, errors.New("ASN provider snapshot is not current")
	}
	rows := []string{}
	for _, row := range doc.Data.Prefixes {
		p, e := netip.ParsePrefix(row.Prefix)
		if e != nil {
			return result, errors.New("ASN provider returned an invalid subnet")
		}
		if !p.Addr().Is4() {
			continue
		}
		for _, timeline := range row.Timelines {
			end, e := parseASNTime(timeline.End)
			if e == nil && !end.Before(result.DataAt) {
				rows = append(rows, row.Prefix)
				break
			}
		}
	}
	result.Prefixes, err = canonicalASNPrefixes(rows)
	if err != nil {
		return result, err
	}
	if len(result.Prefixes) == 0 {
		return result, fmt.Errorf("AS%d has no IPv4 prefixes visible at the provider snapshot", asn)
	}
	result.FetchedAt = time.Now().UTC()
	return result, nil
}
func (s *Server) lookupASN(ctx context.Context, asn uint32, refresh bool) (ASNPrefixResult, error) {
	file := filepath.Join(s.Engine.Dir, "asn-prefix-cache", strconv.FormatUint(uint64(asn), 10)+".json")
	if !refresh {
		if raw, err := os.ReadFile(file); err == nil && len(raw) < 1<<20 {
			var saved ASNPrefixResult
			if json.Unmarshal(raw, &saved) == nil && saved.ASN == asn && time.Since(saved.FetchedAt) >= 0 && time.Since(saved.FetchedAt) < 6*time.Hour {
				if p, e := canonicalASNPrefixes(saved.Prefixes); e == nil && len(p) > 0 {
					saved.Prefixes = p
					saved.Cached = true
					return saved, nil
				}
			}
		}
	}
	fetch := s.ASNFetch
	if fetch == nil {
		fetch = fetchASNPrefixes
	}
	result, err := fetch(ctx, asn)
	if err != nil {
		return result, err
	}
	if !s.Demo {
		dir := filepath.Dir(file)
		if os.MkdirAll(dir, 0700) == nil {
			entries, e := os.ReadDir(dir)
			if e == nil && (len(entries) < 256 || func() bool { _, e := os.Stat(file); return e == nil }()) {
				if data, e := json.Marshal(result); e == nil {
					tmp := file + ".tmp"
					if os.WriteFile(tmp, data, 0600) == nil {
						if os.Rename(tmp, file) != nil {
							os.Remove(tmp)
						}
					}
				}
			}
		}
	}
	return result, nil
}
func (s *Server) asnAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/asn-prefixes" {
		return false
	}
	if r.Method != "POST" {
		fail(w, 405, errors.New("use POST"))
		return true
	}
	var body struct {
		Source      []uint32 `json:"sourceASNs"`
		Destination []uint32 `json:"destinationASNs"`
		Refresh     bool     `json:"refresh"`
	}
	if err := decode(w, r, &body); err != nil {
		fail(w, 400, err)
		return true
	}
	if err := validateASNList(body.Source); err != nil {
		fail(w, 400, err)
		return true
	}
	if err := validateASNList(body.Destination); err != nil {
		fail(w, 400, err)
		return true
	}
	ids := []uint32{}
	seen := map[uint32]bool{}
	for _, id := range append(body.Source, body.Destination...) {
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	if len(ids) == 0 || len(ids) > 16 {
		fail(w, 400, errors.New("supply 1–16 distinct ASNs across source and destination"))
		return true
	}
	if !s.ASNMu.TryLock() {
		fail(w, 409, errors.New("an ASN lookup is already running; retry shortly"))
		return true
	}
	defer s.ASNMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	results := make([]ASNPrefixResult, len(ids))
	errs := make([]error, len(ids))
	slots := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id uint32) {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				errs[i] = ctx.Err()
				return
			}
			results[i], errs[i] = s.lookupASN(ctx, id, body.Refresh)
		}(i, id)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			fail(w, 502, err)
			return true
		}
	}
	collect := func(ids []uint32) ([]string, string, error) {
		rows := []string{}
		at := time.Time{}
		for _, id := range ids {
			for _, v := range results {
				if v.ASN == id {
					rows = append(rows, v.Prefixes...)
					if at.IsZero() || v.FetchedAt.Before(at) {
						at = v.FetchedAt
					}
				}
			}
		}
		prefixes, err := canonicalASNPrefixes(rows)
		stamp := ""
		if !at.IsZero() {
			stamp = at.UTC().Format(time.RFC3339)
		}
		return prefixes, stamp, err
	}
	src, srcAt, err := collect(body.Source)
	if err != nil {
		fail(w, 400, err)
		return true
	}
	dst, dstAt, err := collect(body.Destination)
	if err != nil {
		fail(w, 400, err)
		return true
	}
	reply(w, map[string]any{"sourcePrefixes": src, "destinationPrefixes": dst, "sourceASNResolvedAt": srcAt, "destinationASNResolvedAt": dstAt, "results": results, "automaticRefresh": false})
	return true
}

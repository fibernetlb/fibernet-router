package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

type bgpTableRow struct {
	VRF         string `json:"vrf"`
	Destination string `json:"dst"`
	Peer        string `json:"peer"`
	NextHop     string `json:"nextHop"`
	ASPath      string `json:"asPath"`
	Origin      string `json:"origin"`
	Local       bool   `json:"local"`
	Valid       bool   `json:"valid"`
	Best        bool   `json:"best"`
	Installed   bool   `json:"installed"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Metric      *int   `json:"metric,omitempty"`
	LocalPref   *int   `json:"localPref,omitempty"`
	Weight      *int   `json:"weight,omitempty"`
}
type bgpTableSnapshot struct {
	ID               string
	At               time.Time
	Paths, Installed []bgpTableRow
}
type bgpTableQuery struct {
	VRF, View, Search, Origin string
	Prefix                    netip.Prefix
	Page, Size                int
}

func parseBGPTableQuery(r *http.Request) (bgpTableQuery, error) {
	q, parseErr := url.ParseQuery(r.URL.RawQuery)
	if parseErr != nil {
		return bgpTableQuery{}, errors.New("invalid route query")
	}
	p := bgpTableQuery{VRF: q.Get("vrf"), View: q.Get("view"), Search: strings.ToLower(strings.TrimSpace(q.Get("search"))), Origin: q.Get("origin"), Size: 200}
	if p.VRF == "" {
		p.VRF = "all"
	}
	if p.VRF != "all" {
		if _, err := bgpContext(p.VRF); err != nil {
			return p, err
		}
	}
	if p.View == "" {
		p.View = "rib"
	}
	if p.View != "rib" && p.View != "installed" {
		return p, errors.New("choose all BGP paths or installed routes")
	}
	if p.Origin != "" && p.Origin != "learned" && p.Origin != "local" {
		return p, errors.New("choose all, learned or local origins")
	}
	if len(p.Search) > 256 {
		return p, errors.New("route search is too long")
	}
	prefix := q.Get("prefix")
	if prefix == "" {
		prefix = "0.0.0.0/0"
	}
	var err error
	p.Prefix, err = netip.ParsePrefix(prefix)
	if err != nil || !p.Prefix.Addr().Is4() || p.Prefix != p.Prefix.Masked() {
		return p, errors.New("enter a canonical IPv4 subnet")
	}
	if q.Get("page") != "" {
		p.Page, err = strconv.Atoi(q.Get("page"))
		if err != nil || p.Page < 0 || p.Page > 10000000 {
			return p, errors.New("invalid route page")
		}
	}
	if q.Get("pageSize") != "" {
		p.Size, err = strconv.Atoi(q.Get("pageSize"))
		if err != nil || p.Size < 1 || p.Size > 1000 {
			return p, errors.New("page size must be 1–1000")
		}
	}
	return p, nil
}
func normalizedBGPRoutePrefix(dst string) (string, error) {
	if dst == "" || dst == "default" {
		return "0.0.0.0/0", nil
	}
	if addr, err := netip.ParseAddr(dst); err == nil && addr.Is4() {
		return addr.String() + "/32", nil
	}
	p, err := netip.ParsePrefix(dst)
	if err != nil || !p.Addr().Is4() {
		return "", errors.New("invalid IPv4 destination in routing data")
	}
	return p.Masked().String(), nil
}
func routeContextKey(vrf, prefix string) string { return vrf + "\x00" + prefix }
func bgpTruth(raw json.RawMessage) bool {
	if string(raw) == "true" {
		return true
	}
	var obj struct {
		Overall bool `json:"overall"`
	}
	_ = json.Unmarshal(raw, &obj)
	return obj.Overall
}
func readAllBGPPaths(reader io.Reader) ([]bgpTableRow, error) {
	d := json.NewDecoder(reader)
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("invalid BGP table response")
	}
	rows := []bgpTableRow{}
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return nil, err
		}
		vrf, ok := token.(string)
		if !ok || (vrf != "default" && !validIface(vrf)) {
			return nil, errors.New("invalid BGP routing context")
		}
		token, err = d.Token()
		if err != nil || token != json.Delim('{') {
			return nil, errors.New("invalid BGP routing context data")
		}
		for d.More() {
			field, err := d.Token()
			if err != nil {
				return nil, err
			}
			if field != "routes" {
				var ignored json.RawMessage
				if err = d.Decode(&ignored); err != nil {
					return nil, err
				}
				continue
			}
			token, err = d.Token()
			if err != nil || token != json.Delim('{') {
				return nil, errors.New("invalid BGP route map")
			}
			for d.More() {
				token, err = d.Token()
				if err != nil {
					return nil, err
				}
				rawPrefix, ok := token.(string)
				if !ok {
					return nil, errors.New("invalid BGP prefix key")
				}
				dst, err := normalizedBGPRoutePrefix(rawPrefix)
				if err != nil {
					return nil, err
				}
				var paths []struct {
					Valid     bool            `json:"valid"`
					Best      json.RawMessage `json:"bestpath"`
					Peer      string          `json:"peerId"`
					Path      string          `json:"path"`
					Origin    string          `json:"origin"`
					Metric    *int            `json:"metric"`
					LocalPref *int            `json:"locPrf"`
					Weight    *int            `json:"weight"`
					Nexthops  []struct {
						IP        string `json:"ip"`
						Interface string `json:"interfaceName"`
					} `json:"nexthops"`
				}
				if err = d.Decode(&paths); err != nil {
					return nil, err
				}
				for _, path := range paths {
					local := path.Peer == "" || path.Peer == "(unspec)" || path.Peer == "0.0.0.0"
					peer := path.Peer
					if local {
						peer = "Locally originated"
					}
					hops := []string{}
					interfaces := []string{}
					for _, hop := range path.Nexthops {
						if hop.IP != "" {
							hops = append(hops, hop.IP)
						}
						if hop.Interface != "" {
							interfaces = append(interfaces, hop.Interface)
						}
					}
					rows = append(rows, bgpTableRow{VRF: vrf, Destination: dst, Peer: peer, NextHop: strings.Join(hops, ", "), ASPath: path.Path, Origin: path.Origin, Local: local, Valid: path.Valid, Best: bgpTruth(path.Best), Interface: strings.Join(interfaces, ", "), Metric: path.Metric, LocalPref: path.LocalPref, Weight: path.Weight})
				}
			}
			if _, err = d.Token(); err != nil {
				return nil, err
			}
		}
		if _, err = d.Token(); err != nil {
			return nil, err
		}
	}
	if _, err = d.Token(); err != nil {
		return nil, err
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected data after BGP table")
	}
	return rows, nil
}
func readAllInstalledBGP(reader io.Reader, contexts map[string]string) ([]bgpTableRow, error) {
	d := json.NewDecoder(reader)
	token, err := d.Token()
	if err != nil || token != json.Delim('[') {
		return nil, errors.New("invalid installed BGP routes")
	}
	rows := []bgpTableRow{}
	for d.More() {
		var route struct {
			Destination string                          `json:"dst"`
			Table       any                             `json:"table"`
			Gateway     string                          `json:"gateway"`
			Interface   string                          `json:"dev"`
			Metric      *int                            `json:"metric"`
			Multipath   []struct{ Gateway, Dev string } `json:"multipath"`
		}
		if err = d.Decode(&route); err != nil {
			return nil, err
		}
		dst, err := normalizedBGPRoutePrefix(route.Destination)
		if err != nil {
			return nil, err
		}
		table := "254"
		if route.Table != nil {
			table = fmt.Sprint(route.Table)
		}
		vrf := contexts[table]
		if vrf == "" {
			if table == "254" || table == "main" {
				vrf = "default"
			} else {
				vrf = "table " + table
			}
		}
		gateways := []string{}
		devices := []string{}
		if route.Gateway != "" {
			gateways = append(gateways, route.Gateway)
		}
		if route.Interface != "" {
			devices = append(devices, route.Interface)
		}
		for _, hop := range route.Multipath {
			gateways = append(gateways, hop.Gateway)
			devices = append(devices, hop.Dev)
		}
		rows = append(rows, bgpTableRow{VRF: vrf, Destination: dst, Installed: true, Valid: true, Best: true, Gateway: strings.Join(gateways, ", "), Interface: strings.Join(devices, ", "), Metric: route.Metric})
	}
	if _, err = d.Token(); err != nil {
		return nil, err
	}
	return rows, nil
}
func readBGPCommand(ctx context.Context, args []string, read func(io.Reader) error) error {
	p := exec.CommandContext(ctx, args[0], args[1:]...)
	p.Stderr = &limitedOutput{limit: 4096}
	stdout, err := p.StdoutPipe()
	if err != nil {
		return err
	}
	if err = p.Start(); err != nil {
		return err
	}
	bounded := &io.LimitedReader{R: stdout, N: 512 << 20}
	readErr := read(bounded)
	if readErr != nil || bounded.N == 0 {
		_ = p.Process.Kill()
	}
	waitErr := p.Wait()
	if bounded.N == 0 {
		return errors.New("route snapshot exceeded its read budget; the full table could not be loaded")
	}
	if ctx.Err() != nil {
		return errors.New("route snapshot timed out; retry when routing has settled")
	}
	if readErr != nil {
		return readErr
	}
	if waitErr != nil {
		return errors.New("routing process could not read the full BGP table")
	}
	return nil
}
func buildBGPTable(ctx context.Context) (*bgpTableSnapshot, error) {
	snap := &bgpTableSnapshot{ID: strconv.FormatInt(time.Now().UnixNano(), 36), At: time.Now()}
	contexts := map[string]string{}
	err := readBGPCommand(ctx, []string{"ip", "-j", "-d", "link", "show", "type", "vrf"}, func(r io.Reader) error {
		var links []struct {
			Name string `json:"ifname"`
			Info struct {
				Data struct {
					Table int `json:"table"`
				} `json:"info_data"`
			} `json:"linkinfo"`
		}
		if err := json.NewDecoder(r).Decode(&links); err != nil {
			return err
		}
		for _, link := range links {
			contexts[strconv.Itoa(link.Info.Data.Table)] = link.Name
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = readBGPCommand(ctx, []string{"ip", "-j", "-4", "route", "show", "table", "all", "proto", "bgp"}, func(r io.Reader) error { var e error; snap.Installed, e = readAllInstalledBGP(r, contexts); return e })
	if err != nil {
		return nil, err
	}
	err = readBGPCommand(ctx, []string{"vtysh", "-c", "show bgp vrf all ipv4 unicast json"}, func(r io.Reader) error { var e error; snap.Paths, e = readAllBGPPaths(r); return e })
	if err != nil {
		return nil, err
	}
	installed := map[string]bgpTableRow{}
	for _, row := range snap.Installed {
		installed[routeContextKey(row.VRF, row.Destination)] = row
	}
	for i := range snap.Paths {
		r := &snap.Paths[i]
		if route, ok := installed[routeContextKey(r.VRF, r.Destination)]; ok {
			r.Installed = true
			r.Gateway = route.Gateway
			r.Interface = route.Interface
		}
	}
	less := func(a, b bgpTableRow) bool {
		if a.VRF != b.VRF {
			return a.VRF < b.VRF
		}
		pa, _ := netip.ParsePrefix(a.Destination)
		pb, _ := netip.ParsePrefix(b.Destination)
		if pa.Addr() != pb.Addr() {
			return pa.Addr().Less(pb.Addr())
		}
		if pa.Bits() != pb.Bits() {
			return pa.Bits() < pb.Bits()
		}
		if a.Peer != b.Peer {
			return a.Peer < b.Peer
		}
		return a.ASPath < b.ASPath
	}
	sort.SliceStable(snap.Paths, func(i, j int) bool { return less(snap.Paths[i], snap.Paths[j]) })
	sort.SliceStable(snap.Installed, func(i, j int) bool { return less(snap.Installed[i], snap.Installed[j]) })
	return snap, nil
}
func bgpTablePage(snap *bgpTableSnapshot, q bgpTableQuery) map[string]any {
	rows := snap.Paths
	if q.View == "installed" {
		rows = snap.Installed
	}
	contexts := map[string]bool{}
	for _, row := range snap.Paths {
		contexts[row.VRF] = true
	}
	for _, row := range snap.Installed {
		contexts[row.VRF] = true
	}
	names := []string{}
	for name := range contexts {
		names = append(names, name)
	}
	sort.Strings(names)
	matches := []bgpTableRow{}
	total := 0
	for _, row := range rows {
		p, _ := netip.ParsePrefix(row.Destination)
		if q.VRF != "all" && q.VRF != row.VRF || p.Bits() < q.Prefix.Bits() || !q.Prefix.Contains(p.Addr()) || q.Origin == "learned" && row.Local || q.Origin == "local" && !row.Local {
			continue
		}
		total++
		text := strings.ToLower(strings.Join([]string{row.VRF, row.Destination, row.Peer, row.NextHop, row.ASPath, row.Origin, row.Gateway, row.Interface}, " "))
		if q.Search != "" && !strings.Contains(text, q.Search) {
			continue
		}
		matches = append(matches, row)
	}
	matched := len(matches)
	pages := (matched + q.Size - 1) / q.Size
	page := q.Page
	if pages == 0 {
		page = 0
	} else if page >= pages {
		page = pages - 1
	}
	start := page * q.Size
	end := start + q.Size
	if end > matched {
		end = matched
	}
	return map[string]any{"routes": matches[start:end], "total": total, "matched": matched, "page": page, "pageSize": q.Size, "pages": pages, "snapshot": snap.ID, "at": snap.At.UTC().Format(time.RFC3339), "contexts": names, "view": q.View, "vrf": q.VRF, "prefix": q.Prefix.String()}
}
func (s *Server) bgpTableAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/bgp/table" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	q, err := parseBGPTableQuery(r)
	if err != nil {
		fail(w, 400, err)
		return true
	}
	if !s.Diagnostics.routes.TryLock() {
		fail(w, 429, errors.New("another route lookup is running; retry shortly"))
		return true
	}
	defer s.Diagnostics.routes.Unlock()
	id := r.URL.Query().Get("snapshot")
	snap := s.BGPTable
	if id != "" && (snap == nil || snap.ID != id || time.Since(snap.At) > 5*time.Minute) {
		fail(w, 409, errors.New("route snapshot expired; refresh all routes"))
		return true
	}
	if id == "" && (snap == nil || r.URL.Query().Get("fresh") == "1" || time.Since(snap.At) > 30*time.Second) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		snap, err = buildBGPTable(ctx)
		if err != nil {
			fail(w, 503, err)
			return true
		}
		s.BGPTable = snap
	}
	replyDashboardConfig(w, r, bgpTablePage(snap, q))
	return true
}

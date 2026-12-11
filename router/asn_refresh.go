package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var errASNRefreshDeferred = errors.New("ASN refresh deferred")

type asnRefreshError struct {
	cause   error
	message string
}

func (e *asnRefreshError) Error() string { return e.message }
func (e *asnRefreshError) Unwrap() error { return e.cause }

type ASNRefreshResult struct {
	Rules        int    `json:"rules"`
	ChangedRules int    `json:"changedRules"`
	ASNs         int    `json:"asns"`
	Message      string `json:"message"`
}

func scheduledASNIDs(c Config) ([]uint32, int) {
	ids := map[uint32]bool{}
	rules := 0
	add := func(m ASNMatch) {
		if len(m.SourceASNs)+len(m.DestinationASNs) == 0 {
			return
		}
		rules++
		for _, id := range append(append([]uint32{}, m.SourceASNs...), m.DestinationASNs...) {
			ids[id] = true
		}
	}
	for _, r := range c.SourceNATRules {
		add(r.ASNMatch)
	}
	for _, r := range c.PolicyRules {
		add(r.ASNMatch)
	}
	result := []uint32{}
	for id := range ids {
		result = append(result, id)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result, rules
}

// Merge without discarding explicit static overlaps: when an ASN withdraws a
// covering prefix, the saved static subnet still participates in the next union.
func mergedASNSubnets(static, learned []string) ([]string, error) {
	rows := append(append([]string{}, static...), learned...)
	for _, text := range rows {
		if text == "0.0.0.0/0" {
			return []string{text}, nil
		}
	}
	return canonicalASNPrefixes(rows)
}
func refreshedASNConfig(original Config, results map[uint32]ASNPrefixResult) (Config, int, error) {
	raw, err := json.Marshal(original)
	if err != nil {
		return Config{}, 0, err
	}
	var c Config
	if err = json.Unmarshal(raw, &c); err != nil {
		return c, 0, err
	}
	collect := func(ids []uint32) ([]string, string, error) {
		rows := []string{}
		at := time.Time{}
		for _, id := range ids {
			v, ok := results[id]
			if !ok || len(v.Prefixes) == 0 {
				return nil, "", fmt.Errorf("no valid IPv4 snapshot for AS%d", id)
			}
			rows = append(rows, v.Prefixes...)
			if at.IsZero() || v.FetchedAt.Before(at) {
				at = v.FetchedAt
			}
		}
		p, e := canonicalASNPrefixes(rows)
		if e != nil || len(p) == 0 {
			return nil, "", errors.New("ASN refresh returned an empty or invalid prefix list")
		}
		return p, at.UTC().Format(time.RFC3339), nil
	}
	changed := 0
	for i := range c.SourceNATRules {
		r := &c.SourceNATRules[i]
		different := false
		if len(r.SourceASNs) > 0 {
			p, at, e := collect(r.SourceASNs)
			if e != nil {
				return c, 0, e
			}
			combined, e := mergedASNSubnets(r.SourceStaticSubnets, p)
			if e != nil {
				return c, 0, e
			}
			combined = mergeAddressSubnets(combined, addressListSubnets(c, r.SourceAddressLists))
			different = different || !same(sourceNATSources(*r), combined)
			r.Source = ""
			r.Sources = combined
			r.SourceASNPrefixes = p
			r.SourceASNResolvedAt = at
		}
		if len(r.DestinationASNs) > 0 {
			p, at, e := collect(r.DestinationASNs)
			if e != nil {
				return c, 0, e
			}
			combined, e := mergedASNSubnets(r.DestinationStaticSubnets, p)
			if e != nil {
				return c, 0, e
			}
			combined = mergeAddressSubnets(combined, addressListSubnets(c, r.DestinationAddressLists))
			different = different || !same(r.Destinations, combined)
			r.Destinations = combined
			r.DestinationASNPrefixes = p
			r.DestinationASNResolvedAt = at
		}
		if different {
			changed++
		}
	}
	for i := range c.PolicyRules {
		r := &c.PolicyRules[i]
		different := false
		if len(r.SourceASNs) > 0 {
			p, at, e := collect(r.SourceASNs)
			if e != nil {
				return c, 0, e
			}
			combined, e := mergedASNSubnets(r.SourceStaticSubnets, p)
			if e != nil {
				return c, 0, e
			}
			combined = mergeAddressSubnets(combined, addressListSubnets(c, r.SourceAddressLists))
			different = different || !same(policySources(*r), combined)
			r.Source = ""
			r.Sources = combined
			r.SourceASNPrefixes = p
			r.SourceASNResolvedAt = at
		}
		if len(r.DestinationASNs) > 0 {
			p, at, e := collect(r.DestinationASNs)
			if e != nil {
				return c, 0, e
			}
			combined, e := mergedASNSubnets(r.DestinationStaticSubnets, p)
			if e != nil {
				return c, 0, e
			}
			combined = mergeAddressSubnets(combined, addressListSubnets(c, r.DestinationAddressLists))
			different = different || !same(r.Destinations, combined)
			r.Destinations = combined
			r.DestinationASNPrefixes = p
			r.DestinationASNResolvedAt = at
		}
		if different {
			changed++
		}
	}
	c = resolveAddressListMatches(c)
	return c, changed, nil
}
func reviewAuxiliaryConfig(ctx context.Context, c Config, review bool) error { return nil }
func asnRefreshPlan(p Plan, old, next Config) (Plan, error) {
	if guardNFT(old) != guardNFT(next) {
		return p, errors.New("ASN refresh cannot change firewall settings")
	}
	allowed := []Step{}
	for _, step := range p.Steps {
		if step.Description == "Protect forwarding before network changes" || step.Description == "Finish forwarding guard changes" {
			continue
		}
		name := step.Description
		ok := name == "Update source NAT mappings" || name == "Replace destination-subnet policy rules" || name == "Select VRF for destination policy" || name == "Remove VRF destination policy selector"
		for _, prefix := range []string{"Add VRF client return ", "Update VRF client return ", "Remove VRF client return "} {
			ok = ok || strings.HasPrefix(name, prefix)
		}
		ok = ok || sourceNATNextHopStepAllowed(step, old, next)
		if !ok {
			return p, fmt.Errorf("ASN refresh requires separate network reconciliation first: %s", name)
		}
		allowed = append(allowed, step)
	}
	p.Steps = allowed
	return p, nil
}
func (s *Server) refreshSavedASNs(ctx context.Context) (result ASNRefreshResult, returnErr error) {
	if s.Demo {
		return result, errors.New("read-only preview cannot refresh saved rules")
	}
	if !s.ASNMu.TryLock() {
		return result, fmt.Errorf("%w: another ASN lookup is running", errASNRefreshDeferred)
	}
	defer s.ASNMu.Unlock()
	e := s.Engine
	e.mu.Lock()
	if e.Pending != nil {
		e.mu.Unlock()
		return result, fmt.Errorf("%w: keep or roll back pending network settings first", errASNRefreshDeferred)
	}
	raw, err := json.Marshal(e.Current)
	e.mu.Unlock()
	if err != nil {
		return result, err
	}
	var original Config
	if err = json.Unmarshal(raw, &original); err != nil {
		return result, err
	}
	ids, rules := scheduledASNIDs(original)
	result.Rules = rules
	result.ASNs = len(ids)
	if len(ids) == 0 {
		result.Message = "No saved ASN-linked rules"
		return result, nil
	}
	if len(ids) > 128 {
		return result, errors.New("automatic refresh supports at most 128 distinct ASNs")
	}
	values := make([]ASNPrefixResult, len(ids))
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
			values[i], errs[i] = s.lookupASN(ctx, id, true)
		}(i, id)
	}
	wg.Wait()
	results := map[uint32]ASNPrefixResult{}
	for i, err := range errs {
		if err != nil {
			return result, err
		}
		results[ids[i]] = values[i]
	}
	next, changed, err := refreshedASNConfig(original, results)
	if err != nil {
		return result, err
	}
	result.ChangedRules = changed
	e.mu.Lock()
	defer e.mu.Unlock()
	defer func() {
		if returnErr != nil {
			safe := e.protectedError(returnErr, original, next)
			returnErr = &asnRefreshError{cause: returnErr, message: safe.Error()}
		}
	}()
	if e.Pending != nil || !same(e.Current, original) {
		return result, fmt.Errorf("%w: saved network settings changed during lookup", errASNRefreshDeferred)
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	next = e.normalize(next)
	if err = validate(next); err != nil {
		return result, err
	}
	dir := filepath.Join(e.Dir, "asn-refresh-backups")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return result, err
	}
	if err = os.WriteFile(filepath.Join(dir, time.Now().UTC().Format("20060102T150405.000000000Z")+".json"), raw, 0600); err != nil {
		return result, err
	}
	if changed == 0 {
		if err = e.save("config.json", next); err != nil {
			return result, err
		}
		e.Current = next
		result.Message = "Success: ASN prefix lists unchanged"
		return result, nil
	}
	plan, err := e.plan(next)
	if err != nil {
		return result, err
	}
	plan, err = asnRefreshPlan(plan, original, next)
	if err != nil {
		return result, err
	}
	review := s.AuxiliaryConfigReview
	if review == nil {
		review = reviewAuxiliaryConfig
	}
	if err = review(ctx, next, true); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if _, err = e.applyPlanGuardModeLocked(plan, next, original, true); err != nil {
		return result, err
	}
	rollback := func(cause error) error {
		// The helper reads the committed file. Restore it before reverting runtime
		// state so its watcher cannot keep reapplying the rejected prefix snapshot.
		saveErr := e.save("config.json", original)
		undoErr := e.rollbackLocked()
		restoreCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		wireErr := review(restoreCtx, original, false)
		return fmt.Errorf("ASN update failed: %w; rollback config=%v runtime=%v WireOS=%v", cause, saveErr, undoErr, wireErr)
	}
	if err = ctx.Err(); err != nil {
		return result, rollback(err)
	}
	if err = e.save("config.json", next); err != nil {
		return result, rollback(err)
	}
	if err = review(ctx, next, false); err != nil {
		return result, rollback(err)
	}
	if err = ctx.Err(); err != nil {
		return result, rollback(err)
	}
	if err = os.Remove(filepath.Join(e.Dir, "pending.json")); err != nil {
		return result, rollback(err)
	}
	e.Current = next
	e.Pending = nil
	e.cleanupSourceNATLocked(original, next)
	result.Message = fmt.Sprintf("Success: updated %d ASN-linked rules", changed)
	return result, nil
}

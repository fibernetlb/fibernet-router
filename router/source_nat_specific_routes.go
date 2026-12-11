package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
)

type natSpecificRoute struct {
	Prefix            netip.Prefix
	Outputs           []string
	Metric            int
	Throw, Unresolved bool
}

func natSpecificRoutes(ctx context.Context) ([]natSpecificRoute, error) {
	raw, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "show", "table", "main").Output()
	if err != nil {
		return nil, fmt.Errorf("read specific routes for NAT cleanup: %w", err)
	}
	var rows []struct {
		Dst       string `json:"dst"`
		Dev       string `json:"dev"`
		Type      string `json:"type"`
		Metric    int    `json:"metric"`
		Multipath []struct {
			Dev string `json:"dev"`
		} `json:"multipath"`
	}
	if err = json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	out := []natSpecificRoute{}
	for _, r := range rows {
		if r.Dst == "default" || r.Dst == "0.0.0.0/0" {
			continue
		}
		p, err := netip.ParsePrefix(r.Dst)
		if err != nil {
			a, e := netip.ParseAddr(r.Dst)
			if e != nil || !a.Is4() {
				continue
			}
			p = netip.PrefixFrom(a, 32)
		}
		if !p.Addr().Is4() || p.Bits() == 0 {
			continue
		}
		outputs := []string{}
		if r.Dev != "" {
			outputs = append(outputs, r.Dev)
		}
		for _, n := range r.Multipath {
			if n.Dev != "" && !containsString(outputs, n.Dev) {
				outputs = append(outputs, n.Dev)
			}
		}
		// Negative routes deliberately stop policy fallback; no NAT rule owns egress.
		out = append(out, natSpecificRoute{Prefix: p.Masked(), Outputs: outputs, Metric: r.Metric, Throw: r.Type == "throw", Unresolved: len(outputs) == 0 && (r.Type == "" || r.Type == "unicast")})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Prefix.Bits() != out[j].Prefix.Bits() {
			return out[i].Prefix.Bits() > out[j].Prefix.Bits()
		}
		return out[i].Metric < out[j].Metric
	})
	return out, nil
}
func containsString(rows []string, s string) bool {
	for _, v := range rows {
		if v == s {
			return true
		}
	}
	return false
}
func natSpecificOutput(routes []natSpecificRoute, f natCleanupFlow) (string, bool, bool) {
	address := netip.AddrFrom4([4]byte{byte(f.Destination >> 24), byte(f.Destination >> 16), byte(f.Destination >> 8), byte(f.Destination)})
	for _, r := range routes {
		if r.Prefix.Contains(address) {
			if r.Throw {
				return "", false, false
			}
			if r.Unresolved || len(r.Outputs) > 1 {
				return "", true, true
			}
			if len(r.Outputs) == 1 {
				return r.Outputs[0], true, false
			}
			return "", true, false
		}
	}
	return "", false, false
}

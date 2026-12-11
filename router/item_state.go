package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
)

// Removing an IPv4 address can also remove its connected route and secondary
// addresses. Refuse collateral removal of retained objects during planning.
func (e *Engine) checkAddressRemoval(a Address, next Config) error {
	p, err := netip.ParsePrefix(a.CIDR)
	if err != nil {
		return err
	}
	out, err := e.Run(cmd("ip", "-j", "-4", "addr", "show", "dev", a.Interface))
	if err != nil {
		return err
	}
	var links []struct {
		Info []struct {
			Local     string `json:"local"`
			Prefix    int    `json:"prefixlen"`
			Secondary bool   `json:"secondary"`
		} `json:"addr_info"`
	}
	if err = json.Unmarshal([]byte(out), &links); err != nil {
		return err
	}
	secondary := false
	for _, link := range links {
		for _, x := range link.Info {
			if fmt.Sprintf("%s/%d", x.Local, x.Prefix) == a.CIDR {
				secondary = x.Secondary
			}
		}
	}
	alternatives := []netip.Prefix{}
	for _, link := range links {
		for _, x := range link.Info {
			cidr := fmt.Sprintf("%s/%d", x.Local, x.Prefix)
			if cidr == a.CIDR {
				continue
			}
			other, parseErr := netip.ParsePrefix(cidr)
			if parseErr != nil {
				continue
			}
			if !secondary && other.Masked() == p.Masked() {
				return fmt.Errorf("disable or remove secondary address %s before disabling or removing %s", cidr, a.CIDR)
			}
			retained := true
			for _, old := range e.Current.Addresses {
				if !old.Disabled && old.Interface == a.Interface && old.CIDR == cidr && !has(next.Addresses, old) {
					retained = false
				}
			}
			if retained {
				alternatives = append(alternatives, other)
			}
		}
	}
	for _, added := range next.Addresses {
		if added.Disabled || added.Interface != a.Interface || has(e.Current.Addresses, added) {
			continue
		}
		other, parseErr := netip.ParsePrefix(added.CIDR)
		if parseErr != nil {
			continue
		}
		if !secondary && other.Masked() == p.Masked() {
			return fmt.Errorf("add replacement address %s after removing %s to avoid removing a secondary address", added.CIDR, a.CIDR)
		}
		alternatives = append(alternatives, other)
	}
	reachable := func(gateway string) bool {
		ip, parseErr := netip.ParseAddr(gateway)
		if parseErr != nil || !p.Contains(ip) {
			return true
		}
		for _, other := range alternatives {
			if other.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, r := range next.Routes {
		if !r.Disabled && r.Interface == a.Interface && !reachable(r.Gateway) {
			return fmt.Errorf("disable or move route %s before disabling or removing IP %s; its gateway needs this address", r.Destination, a.CIDR)
		}
	}
	// Protect external routes whose gateway depends on this connected subnet.
	out, err = e.Run(cmd("ip", "-j", "-4", "route", "show", "table", "all", "dev", a.Interface))
	if err != nil {
		return err
	}
	var routes []struct {
		Destination string `json:"dst"`
		Gateway     string `json:"gateway"`
		Metric      int    `json:"metric"`
		Protocol    any    `json:"protocol"`
		Table       any    `json:"table"`
	}
	if err = json.Unmarshal([]byte(out), &routes); err != nil {
		return err
	}
	for _, r := range routes {
		if r.Gateway == "" || reachable(r.Gateway) {
			continue
		}
		owned := false
		for _, old := range e.Current.Routes {
			if !old.Disabled && old.Interface == a.Interface && old.Destination == r.Destination && old.Gateway == r.Gateway && old.Metric == r.Metric && fmt.Sprint(r.Protocol) == "242" && (r.Table == nil || fmt.Sprint(r.Table) == "main" || fmt.Sprint(r.Table) == "254") {
				owned = true
			}
		}
		if !owned {
			for _, table := range allPolicyTables(e.Current) {
				for _, old := range tableRoutes(table) {
					dst := r.Destination
					if dst == "default" {
						dst = "0.0.0.0/0"
					}
					if old.Interface == a.Interface && old.Destination == dst && old.Gateway == r.Gateway && old.Metric == r.Metric && jsonNumber(r.Table) == uint64(table.ID) && fmt.Sprint(r.Protocol) == "242" {
						owned = true
					}
				}
			}
		}
		if !owned {
			return fmt.Errorf("IP %s supports an unmanaged route to %s; reconcile that route before disabling the address", a.CIDR, r.Destination)
		}
	}
	return nil
}

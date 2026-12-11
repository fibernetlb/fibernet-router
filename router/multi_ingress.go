package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// A saved row may select one interface or a bounded interface set. Keeping a
// set in one policy preserves one priority, one NAT identity and one graph.
func ingressNames(one string, many []string) []string {
	if len(many) > 0 {
		return many
	}
	if one != "" {
		return []string{one}
	}
	return nil
}
func validIngressNames(one string, many []string) bool {
	if len(many) == 0 {
		return validIface(one)
	}
	if one != "" || len(many) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, name := range many {
		if !validIface(name) || name == "lo" || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
func containsIngress(one string, many []string, name string) bool {
	for _, v := range ingressNames(one, many) {
		if v == name {
			return true
		}
	}
	return false
}
func enabledIngressNames(c Config, one string, many []string) []string {
	result := []string{}
	for _, v := range ingressNames(one, many) {
		if interfaceAvailable(c, v) {
			result = append(result, v)
		}
	}
	return result
}
func ingressMatchNFT(c Config, one string, many []string) string {
	if len(many) == 0 {
		return "iifname " + strconv.Quote(one)
	}
	names := []string{}
	for _, v := range enabledIngressNames(c, one, many) {
		names = append(names, strconv.Quote(v))
	}
	return "iifname { " + strings.Join(names, ", ") + " }"
}
func sourceIngressAvailable(c Config, r SourceNATRule) bool {
	return r.AnyIngress || len(enabledIngressNames(c, r.Ingress, r.Ingresses)) > 0
}
func sourceIngressOverlap(a, b SourceNATRule) bool {
	if a.AnyIngress || b.AnyIngress {
		return true
	}
	for _, v := range ingressNames(a.Ingress, a.Ingresses) {
		if containsIngress(b.Ingress, b.Ingresses, v) {
			return true
		}
	}
	return false
}
func policyActiveIngresses(c Config, r PolicyRule) PolicyRule {
	if len(r.Ingresses) > 0 {
		r.Ingresses = enabledIngressNames(c, r.Ingress, r.Ingresses)
	}
	return r
}
func policyIngressLabel(r PolicyRule) string {
	return strings.Join(ingressNames(r.Ingress, r.Ingresses), ", ")
}

func policyReturnValidationRule(c Config, r PolicyRule) Config {
	if len(r.Ingresses) > 0 {
		return c
	}
	return policyReturnValidationConfig(c, r.Ingress)
}
func policyMatchSources(c Config, r PolicyRule) []string {
	if len(r.Ingresses) > 0 && r.VRF != "" && anySource(policySources(r)) {
		sources, _ := vrfPolicyClientSources(c, r)
		return sources
	}
	return policySources(r)
}

// A wildcard on a set of client interfaces only steers clients for which the
// saved main-table configuration supplies a return path. Connected client
// networks and routed clients are both included; defaults are never imported.
func multiIngressClientSources(c Config, r PolicyRule) ([]string, error) {
	selected := enabledIngressNames(c, r.Ingress, r.Ingresses)
	seen := map[string]bool{}
	covered := map[string]bool{}
	sources := []string{}
	add := func(text string) {
		p, err := netip.ParsePrefix(text)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
			return
		}
		p = p.Masked()
		for _, text := range r.SourceExcludedSubnets {
			x, e := netip.ParsePrefix(text)
			if e == nil && x.Bits() <= p.Bits() && x.Contains(p.Addr()) {
				return
			}
		}
		iface, _, ok := mainClientReturnPath(c, p)
		if !ok || !containsIngress("", selected, iface) {
			return
		}
		covered[iface] = true
		if !seen[p.String()] {
			seen[p.String()] = true
			sources = append(sources, p.String())
		}
	}
	for _, route := range c.Routes {
		if !route.Disabled && route.VRF == "" && route.Gateway != "" && containsIngress("", selected, route.Interface) {
			add(route.Destination)
		}
	}
	for _, address := range c.Addresses {
		if !address.Disabled && interfaceRoutingVRF(c, address.Interface) == "" && containsIngress("", selected, address.Interface) {
			add(address.CIDR)
		}
	}
	for _, name := range selected {
		if !covered[name] {
			return nil, fmt.Errorf("global policy %q needs an enabled main-table client return route or connected IPv4 subnet on %s: %w", r.Name, name, errClientReturnUnavailable)
		}
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("global policy %q has no available client return paths: %w", r.Name, errClientReturnUnavailable)
	}
	sort.Strings(sources)
	return sources, nil
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
)

func hasVRFPolicy(c Config) bool {
	for _, r := range allPolicyRules(c) {
		if r.VRF != "" {
			return true
		}
	}
	return false
}
func policyRuleMark(c Config, r PolicyRule) string {
	if r.NextHop {
		return fmt.Sprintf("0x%08x", 0x4e460000|r.TableID)
	}
	if r.VRF == "" {
		for _, t := range c.PolicyTables {
			if t.ID == r.TableID {
				return policyTableMark(t)
			}
		}
		return policyMark(r.TableID)
	}
	v, _ := configuredVRF(c, r.VRF)
	return fmt.Sprintf("0x%08x", 0x4e450000|v.Table)
}

// The explicit main-table client return route also supplies the VRF return
// gateway. This keeps replies to private clients out of the provider default.
func vrfPolicyClientSources(c Config, r PolicyRule) ([]string, error) {
	sources := policySources(r)
	if !anySource(sources) {
		return sources, nil
	}
	// allPolicyRules may already add management exclusions. Require a real user
	// exclusion as well for wildcard VRF policies.
	userExclusions := 0
	for _, text := range r.SourceExcludedSubnets {
		protected := false
		for _, ip := range protectedIPs {
			if text == ip+"/32" {
				protected = true
			}
		}
		if !protected {
			userExclusions++
		}
	}
	if userExclusions == 0 {
		return nil, errors.New("Any source VRF policy requires an enabled source exclusion subnet or address list")
	}
	if len(r.Ingresses) > 0 {
		return multiIngressClientSources(c, r)
	}
	result := []string{}
	seen := map[string]bool{}
	for _, route := range c.Routes {
		if route.Disabled || route.VRF != "" || !containsIngress(r.Ingress, r.Ingresses, route.Interface) || route.Gateway == "" {
			continue
		}
		p, e := netip.ParsePrefix(route.Destination)
		if e != nil || !p.Addr().Is4() || p.Bits() == 0 || seen[route.Destination] {
			continue
		}
		excluded := false
		for _, text := range r.SourceExcludedSubnets {
			x, e := netip.ParsePrefix(text)
			if e == nil && x.Bits() <= p.Bits() && x.Contains(p.Addr()) {
				excluded = true
				break
			}
		}
		if !excluded {
			seen[route.Destination] = true
			result = append(result, route.Destination)
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("Any source VRF policy %q needs specific enabled main-table client return routes via %s: %w", r.Name, r.Ingress, errClientReturnUnavailable)
	}
	return result, nil
}
func vrfPolicyReturns(c Config, r PolicyRule) ([]clientRoute, error) {
	v, ok := configuredVRF(c, r.VRF)
	if !ok {
		return nil, errors.New("policy references an unknown VRF")
	}
	var result []clientRoute
	sources, sourceErr := vrfPolicyClientSources(c, r)
	if sourceErr != nil {
		return nil, sourceErr
	}
	for _, s := range sources {
		prefix, err := netip.ParsePrefix(s)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 {
			return nil, errors.New("VRF policy requires specific IPv4 client source subnets")
		}
		iface, gateway, found := mainClientReturnPath(c, prefix)
		if !found {
			return nil, fmt.Errorf("VRF policy %q needs an enabled main-table return route or connected client subnet covering %s via client ingress %s: %w", r.Name, s, policyIngressLabel(r), errClientReturnUnavailable)
		}
		if !containsIngress(r.Ingress, r.Ingresses, iface) {
			return nil, fmt.Errorf("VRF policy %q: the main-table return path for %s uses %s; select that client ingress instead of %s", r.Name, s, iface, policyIngressLabel(r))
		}

		n := clientRoute{v.Table, s, gateway, iface}
		for _, p := range c.VRFClients {
			if p.VRF == r.VRF {
				for _, source := range p.Sources {
					if source == s && (p.Ingress != n.Interface || p.Gateway != n.Gateway) {
						return nil, errors.New("VRF policy return route conflicts with a client Internet path")
					}
				}
			}
		}
		for _, other := range allPolicyRules(c) {
			if other.VRF == r.VRF && !containsIngress(other.Ingress, other.Ingresses, iface) {
				otherSources, _ := vrfPolicyClientSources(c, other)
				for _, source := range otherSources {
					if source == s {
						return nil, errors.New("VRF policy return subnet is ambiguous across client interfaces")
					}
				}
			}
		}
		result = append(result, n)
	}
	return result, nil
}
func vrfPolicyTargets(c Config) map[int]bool {
	targets := map[int]bool{}
	for _, r := range activePolicy(c) {
		if r.VRF != "" && !r.NextHop {
			if v, ok := configuredVRF(c, r.VRF); ok {
				targets[v.Table] = true
			}
		}
	}
	return targets
}
func vrfPolicySelector(verb string, table int) Command {
	return cmd("ip", "-4", "rule", verb, "priority", "850", "fwmark", fmt.Sprintf("0x%08x/0xffffffff", 0x4e450000|table), "lookup", strconv.Itoa(table), "protocol", "247")
}

// These selectors own only exact saved VRF marks. Existing tables, routes and
// BGP state remain managed by their original VRF owners, including the standard
// unreachable default that prevents lookup fallback to another ISP.
func (e *Engine) vrfPolicySteps(c Config) ([]Step, error) {
	if !hasVRFPolicy(c) && !hasVRFPolicy(e.Current) {
		return nil, nil
	}
	owner := e.Current
	if e.restorePolicyOwner != nil {
		owner = *e.restorePolicyOwner
	}
	old, want := vrfPolicyTargets(owner), vrfPolicyTargets(c)
	out, err := e.Run(cmd("ip", "-j", "-4", "rule", "show"))
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if err = json.Unmarshal([]byte(out), &rows); err != nil {
		return nil, err
	}
	actual := map[int]bool{}
	for _, r := range rows {
		mark := jsonNumber(r["fwmark"])
		if jsonNumber(r["priority"]) != 850 && (mark&0xffff0000) != 0x4e450000 {
			continue
		}
		table := int(jsonNumber(r["table"]))
		valid := old[table] && jsonNumber(r["priority"]) == 850 && mark == uint64(0x4e450000|table) && jsonNumber(r["protocol"]) == 247
		if m, ok := r["fwmask"]; ok && jsonNumber(m) != 0xffffffff {
			valid = false
		}
		if s, ok := r["src"]; ok && s != "all" && s != "0.0.0.0/0" {
			valid = false
		}
		for k := range r {
			switch k {
			case "priority", "table", "fwmark", "fwmask", "protocol", "src":
			default:
				valid = false
			}
		}
		if !valid || actual[table] {
			return nil, errors.New("VRF policy selector conflicts with an existing routing rule")
		}
		actual[table] = true
	}
	ids := []int{}
	for t := range old {
		ids = append(ids, t)
	}
	for t := range want {
		if !old[t] {
			ids = append(ids, t)
		}
	}
	sort.Ints(ids)
	var steps []Step
	for _, t := range ids {
		if actual[t] && !want[t] {
			steps = append(steps, Step{"Remove VRF destination policy selector", vrfPolicySelector("del", t), vrfPolicySelector("add", t)})
		}
		if want[t] && !actual[t] {
			steps = append(steps, Step{"Select VRF for destination policy", vrfPolicySelector("add", t), vrfPolicySelector("del", t)})
		}
	}
	return steps, nil
}

// Resolve the saved main-table path without assuming every client has a router
// behind it. Enabled IPv4 addresses supply directly connected, scope-link paths.
// Longer routes win; connected metric zero wins over less-preferred static routes.
func mainClientReturnPath(c Config, source netip.Prefix) (iface, gateway string, found bool) {
	best, metric := -1, int(^uint(0)>>1)
	covers := func(p netip.Prefix) bool {
		return p.Addr().Is4() && p.Bits() > 0 && p.Bits() <= source.Bits() && p.Contains(source.Addr())
	}
	for _, r := range c.Routes {
		if r.Disabled || r.VRF != "" || r.Gateway == "" || interfaceRoutingVRF(c, r.Interface) != "" || !interfaceAvailable(c, r.Interface) {
			continue
		}
		p, err := netip.ParsePrefix(r.Destination)
		if err != nil || !covers(p) {
			continue
		}
		if p.Bits() > best || p.Bits() == best && r.Metric < metric {
			best, metric = p.Bits(), r.Metric
			iface, gateway, found = r.Interface, r.Gateway, true
		}
	}
	for _, a := range c.Addresses {
		if a.Disabled || interfaceRoutingVRF(c, a.Interface) != "" || !interfaceAvailable(c, a.Interface) {
			continue
		}
		p, err := netip.ParsePrefix(a.CIDR)
		if err != nil || !covers(p.Masked()) {
			continue
		}
		if p.Bits() > best || p.Bits() == best && metric > 0 {
			best, metric = p.Bits(), 0
			iface, gateway, found = a.Interface, "", true
		}
	}
	return
}

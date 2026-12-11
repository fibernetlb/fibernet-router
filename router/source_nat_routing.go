package main

import (
	"net/netip"
	"sort"
)

// A combined mapping is the sole saved object. Its routing classifier and VRF
// return routes are derived for planning, apply, rollback and boot recovery.
func allPolicyRules(c Config) []PolicyRule {
	c = resolveAddressListMatches(c)
	rules := append([]PolicyRule{}, c.PolicyRules...)
	for i, r := range sourceNATPositionConfig(c).SourceNATRules {
		if r.RoutingVRF != "" || r.NextHop != "" {
			rule := PolicyRule{TransportMatch: r.TransportMatch, ASNMatch: r.ASNMatch, Name: r.Name, VRF: r.RoutingVRF, Sources: sourceNATSources(r), Ingress: r.Ingress, Ingresses: r.Ingresses, Destinations: r.Destinations, Priority: r.RoutingPriority, Disabled: r.Disabled}
			if r.NextHop != "" {
				rule.TableID = 30000 + i
				rule.NextHop = true
			}
			rules = append(rules, rule)
		}
	}
	for i := range rules {
		rules[i].ASNMatch = protectAnySource(resolvedMatchExclusions(c, rules[i].ASNMatch), policySources(rules[i]))
	}
	return rules
}
func sourceNATDestinationsOverlap(a, b SourceNATRule) bool {
	if len(a.Destinations) == 0 || len(b.Destinations) == 0 {
		return true
	}
	for _, x := range a.Destinations {
		p, err := netip.ParsePrefix(x)
		if err != nil {
			return true
		}
		for _, y := range b.Destinations {
			q, err := netip.ParsePrefix(y)
			if err != nil || p.Overlaps(q) {
				return true
			}
		}
	}
	return false
}

// Preserve NAT-only positions and sort the combined slots by the same priority
// used by policyNFT. NAT-only rules retain their saved order for first-match processing.
func orderedSourceNATRules(c Config) []SourceNATRule {
	if c.SourceNATOrderByPosition {
		return sourceNATPositionConfig(c).SourceNATRules
	}
	result := append([]SourceNATRule{}, c.SourceNATRules...)
	combined := []SourceNATRule{}
	for _, r := range result {
		if r.RoutingVRF != "" || r.NextHop != "" {
			combined = append(combined, r)
		}
	}
	sort.SliceStable(combined, func(i, j int) bool { return combined[i].RoutingPriority < combined[j].RoutingPriority })
	next := 0
	for i, r := range result {
		if r.RoutingVRF != "" || r.NextHop != "" {
			result[i] = combined[next]
			next++
		}
	}
	return result
}

// Distinct subnet selectors may intersect. Only fully duplicate selectors on a
// shared ingress/egress need to be rejected when no routing priority separates them.
func sourceNATSameMatches(a, b SourceNATRule) bool {
	sourceA, _ := mergedASNSubnets(nil, sourceNATSources(a))
	sourceB, _ := mergedASNSubnets(nil, sourceNATSources(b))
	da, db := a.Destinations, b.Destinations
	if len(da) == 0 {
		da = []string{"0.0.0.0/0"}
	}
	if len(db) == 0 {
		db = []string{"0.0.0.0/0"}
	}
	destA, _ := mergedASNSubnets(nil, da)
	destB, _ := mergedASNSubnets(nil, db)
	xa, _ := mergedASNSubnets(nil, a.SourceExcludedSubnets)
	xb, _ := mergedASNSubnets(nil, b.SourceExcludedSubnets)
	ya, _ := mergedASNSubnets(nil, a.DestinationExcludedSubnets)
	yb, _ := mergedASNSubnets(nil, b.DestinationExcludedSubnets)
	return sameTransportMatch(a.TransportMatch, b.TransportMatch) && same(sourceA, sourceB) && same(destA, destB) && same(xa, xb) && same(ya, yb) && same(a.SourceExcludedAddressLists, b.SourceExcludedAddressLists) && same(a.DestinationExcludedAddressLists, b.DestinationExcludedAddressLists)
}

// Every saved row reserves a priority, including disabled and NAT-only rows.
// Separate policy-rule priorities are skipped and never modified.
func sourceNATPositionPriorities(c Config) []int {
	reserved := map[int]bool{}
	for _, r := range c.PolicyRules {
		reserved[r.Priority] = true
	}
	priorities := make([]int, len(c.SourceNATRules))
	next := 1
	for i := range priorities {
		for reserved[next] {
			next++
		}
		priorities[i] = next
		next++
	}
	return priorities
}
func sourceNATPositionConfig(c Config) Config {
	if !c.SourceNATOrderByPosition {
		return c
	}
	c.SourceNATRules = append([]SourceNATRule{}, c.SourceNATRules...)
	priorities := sourceNATPositionPriorities(c)
	for i := range c.SourceNATRules {
		if c.SourceNATRules[i].RoutingVRF != "" || c.SourceNATRules[i].NextHop != "" {
			c.SourceNATRules[i].RoutingPriority = priorities[i]
		}
	}
	return c
}

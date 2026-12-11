package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Cleanup is an event-driven post-commit operation, never a monitoring poll.
// A failed cleanup does not undo an already committed network configuration.
type NATCleanupReport struct {
	At        time.Time `json:"at"`
	Scanned   int       `json:"scanned"`
	Reset     int       `json:"reset"`
	Expired   int       `json:"expired"`
	Ambiguous int       `json:"ambiguous"`
	Error     string    `json:"error,omitempty"`
	Evaluated int       `json:"evaluated,omitempty"`
	Phase     string    `json:"phase,omitempty"`
}

func (e *Engine) cleanupSourceNATLocked(previous, next Config) {
	if e.NATCleanup == nil || (previous.PreferMainSpecificRoutes == next.PreferMainSpecificRoutes && reflect.DeepEqual(compileNATCleanup(previous), compileNATCleanup(next))) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	report, err := e.NATCleanup(ctx, previous, next)
	report.At = time.Now().UTC()
	if err != nil {
		report.Error = err.Error()
		log.Printf("Source NAT cleanup incomplete: %v", err)
	}
	e.LastNATCleanup = &report
	log.Printf("Source NAT cleanup: scanned=%d reset=%d expired=%d ambiguous=%d", report.Scanned, report.Reset, report.Expired, report.Ambiguous)
}

// Compile prefix indexes once: matching a large ASN list costs at most 33 map
// lookups per address, rather than parsing every prefix for every connection.
type natPrefixIndex map[int]map[uint32]bool

func natIPv4(a netip.Addr) uint32 { v := a.As4(); return binary.BigEndian.Uint32(v[:]) }
func natMask(bits int) uint32 {
	if bits == 0 {
		return 0
	}
	return ^uint32(0) << uint(32-bits)
}
func natPrefixes(rows []string) natPrefixIndex {
	out := natPrefixIndex{}
	for _, text := range rows {
		p, err := netip.ParsePrefix(text)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		b := p.Bits()
		if out[b] == nil {
			out[b] = map[uint32]bool{}
		}
		out[b][natIPv4(p.Addr())&natMask(b)] = true
	}
	return out
}
func (p natPrefixIndex) contains(ip uint32) bool {
	for bits, rows := range p {
		if rows[ip&natMask(bits)] {
			return true
		}
	}
	return false
}

type natCleanupAction struct{ Public, VRF, Egress, NextHop string }
type natCleanupRule struct {
	Ingress                                                      string
	Outputs                                                      []string
	Action                                                       natCleanupAction
	Sources, Destinations, ExcludedSources, ExcludedDestinations natPrefixIndex
	Protocols                                                    map[uint8]bool
	SourcePorts, DestinationPorts                                []torchPortRange
}

func compileNATCleanup(c Config) []natCleanupRule {
	c = resolveAddressListMatches(c)
	out := []natCleanupRule{}
	numbers := map[string]uint8{"icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "ah": 51, "ospf": 89, "sctp": 132}
	for _, r := range orderedSourceNATRules(c) {
		if r.Disabled || !sourceIngressAvailable(c, r) {
			continue
		}
		outputs := []string{}
		for _, iface := range r.Egress {
			if interfaceAvailable(c, iface) {
				outputs = append(outputs, iface)
			}
		}
		sort.Strings(outputs)
		if len(outputs) == 0 {
			continue
		}
		m := protectAnySource(resolvedMatchExclusions(c, r.ASNMatch), sourceNATSources(r))
		p, _ := transportProtocol(r.Protocol)
		protocols := map[uint8]bool{}
		if p != "" {
			for _, v := range strings.Split(p, ",") {
				protocols[numbers[v]] = true
			}
		}
		sp, _ := transportPorts(r.SourcePorts)
		dp, _ := transportPorts(r.DestinationPorts)
		ingresses := enabledIngressNames(c, r.Ingress, r.Ingresses)
		if r.AnyIngress {
			ingresses = []string{"*"}
		}
		for _, ingress := range ingresses {
			out = append(out, natCleanupRule{ingress, outputs, natCleanupAction{r.PublicIP, r.RoutingVRF, strings.Join(outputs, ","), r.NextHop}, natPrefixes(sourceNATSources(r)), natPrefixes(r.Destinations), natPrefixes(m.SourceExcludedSubnets), natPrefixes(m.DestinationExcludedSubnets), protocols, sp, dp})
		}
	}
	return out
}

type natCleanupFlow struct {
	Source, Destination, Public uint32
	Protocol                    uint8
	SourcePort, DestinationPort uint16
	Tuple, ID                   []byte
}

func natPortMatches(rows []torchPortRange, port uint16) bool {
	if len(rows) == 0 {
		return true
	}
	for _, r := range rows {
		if port >= r.first && port <= r.last {
			return true
		}
	}
	return false
}
func (r natCleanupRule) matches(f natCleanupFlow) bool {
	return (len(r.Protocols) == 0 || r.Protocols[f.Protocol]) && natPortMatches(r.SourcePorts, f.SourcePort) && natPortMatches(r.DestinationPorts, f.DestinationPort) && r.Sources.contains(f.Source) && (len(r.Destinations) == 0 || r.Destinations.contains(f.Destination)) && !r.ExcludedSources.contains(f.Source) && !r.ExcludedDestinations.contains(f.Destination)
}
func natCleanupWinner(rules []natCleanupRule, f natCleanupFlow, ingress, egress string) *natCleanupRule {
	for i := range rules {
		r := &rules[i]
		if (r.Ingress != "*" && r.Ingress != ingress) || !r.matches(f) {
			continue
		}
		if egress == "" {
			return r
		}
		for _, o := range r.Outputs {
			if o == egress {
				return r
			}
		}
	}
	return nil
}

// Conntrack does not record the ingress or egress interface. Enumerate plausible
// old paths and require agreement; never guess across overlapping interfaces.
func natCleanupNeeded(old, next []natCleanupRule, f natCleanupFlow) (reset, ambiguous bool) {
	return natCleanupNeededWithRoutes(old, next, f, nil, false, false)
}
func natCleanupNeededWithRoutes(old, next []natCleanupRule, f natCleanupFlow, routes []natSpecificRoute, preferOld, preferNext bool) (reset, ambiguous bool) {
	type path struct{ ingress, egress string }
	paths := map[path]bool{}
	for _, ingress := range natCleanupIngresses(old, next) {
		for _, r := range old {
			if (r.Ingress == "*" || r.Ingress == ingress) && r.matches(f) {
				for _, o := range r.Outputs {
					paths[path{ingress, o}] = true
				}
			}
		}
	}
	found := false
	var decision bool
	var target natCleanupAction
	specific, hasSpecific, multiple := natSpecificOutput(routes, f)
	if multiple && (preferOld || preferNext) {
		return false, true
	}
	for p := range paths {
		before := natCleanupWinner(old, f, p.ingress, p.egress)
		if before != nil && before.Action.NextHop == "" && preferOld && hasSpecific && p.egress != specific {
			continue
		}
		if before == nil {
			continue
		}
		if !natPublicContains(before.Action.Public, f.Public) {
			continue
		}
		// A combined rule selects its provider before postrouting. A NAT-only rule
		// retains the old egress, so selectors on other providers cannot steal it.
		after := natCleanupWinner(next, f, p.ingress, "")
		if preferNext && hasSpecific && (after == nil || after.Action.NextHop == "") {
			after = nil
			if specific != "" {
				after = natCleanupWinner(next, f, p.ingress, specific)
			}
		} else if after == nil || (after.Action.VRF == "" && after.Action.NextHop == "") {
			after = natCleanupWinner(next, f, p.ingress, p.egress)
		}
		action := natCleanupAction{}
		if after != nil {
			action = after.Action
		}
		changed := natCleanupActionChanged(before.Action, action, f.Public)
		// Ownership above skips bindings already translated to a different new IP.
		// A provider-only action change resets the affected managed binding once.
		if found && (decision != changed || target != action) {
			return false, true
		}
		found = true
		decision = changed
		target = action
	}
	return found && decision, false
}

func cleanupSourceNAT(ctx context.Context, previous, next Config) (report NATCleanupReport, err error) {
	old, newRules := compileNATCleanup(previous), compileNATCleanup(next)
	if previous.PreferMainSpecificRoutes == next.PreferMainSpecificRoutes && reflect.DeepEqual(old, newRules) {
		return report, nil
	}
	report.Phase = "read routes"
	var routes []natSpecificRoute
	if previous.PreferMainSpecificRoutes || next.PreferMainSpecificRoutes {
		routes, err = natSpecificRoutes(ctx)
		if err != nil {
			return report, err
		}
	}
	report.Phase = "dump connections"
	socket, err := openNATConntrack(ctx)
	if err != nil {
		return report, err
	}
	defer socket.close()
	flows, err := socket.dump()
	if err != nil {
		return report, err
	} // No deletion from partial dumps.
	report.Scanned = len(flows)
	report.Phase = "classify connections"
	matcher := newNATCleanupMatcher(old, newRules, routes, previous.PreferMainSpecificRoutes, next.PreferMainSpecificRoutes)
	targets := []natCleanupFlow{}
	for _, f := range flows {
		if err = ctx.Err(); err != nil {
			return report, fmt.Errorf("classifying existing NAT connections: %w", err)
		}
		reset, ambiguous := matcher.needed(f)
		report.Evaluated++
		if ambiguous {
			report.Ambiguous++
		}
		if reset {
			targets = append(targets, f)
		}
	}
	if len(targets) > 5000 {
		return report, fmt.Errorf("%d affected connections exceed the safe 5000-session limit; no connections reset", len(targets))
	}
	report.Phase = "reset connections"
	for _, f := range targets {
		if err = ctx.Err(); err != nil {
			return report, err
		}
		deleted, deleteErr := socket.remove(f)
		if deleteErr != nil {
			return report, deleteErr
		}
		if deleted {
			report.Reset++
		} else {
			report.Expired++
		}
	}
	report.Phase = "complete"
	return report, nil
}

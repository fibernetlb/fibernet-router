package main

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// Derived objects are not separately saved or edited. Row order allocates table
// handles outside the manually configurable policy/VRF range. Reordering is
// reconciled against the previous configuration with the existing journal.
func allPolicyTables(c Config) []PolicyTable {
	out := append([]PolicyTable{}, c.PolicyTables...)
	for i := range out {
		out[i] = automaticPolicyTable(c, out[i])
	}
	for i, r := range c.SourceNATRules {
		if r.NextHop == "" {
			continue
		}
		iface := ""
		if len(r.Egress) == 1 {
			iface = r.Egress[0]
		}
		out = append(out, PolicyTable{ID: 30000 + i, Name: "Source NAT: " + r.Name, Gateway: r.NextHop, Interface: iface, Metric: 100, Disabled: r.Disabled, NextHop: true})
	}
	return out
}
func policyTableMark(t PolicyTable) string {
	if t.Force {
		return fmt.Sprintf("0x%08x", 0x4e480000|t.ID)
	}
	if t.NextHop {
		return fmt.Sprintf("0x%08x", 0x4e460000|t.ID)
	}
	return policyMark(t.ID)
}
func policyTablePriority(t PolicyTable) int {
	if t.Force {
		return 815
	}
	if t.NextHop {
		return 830
	}
	return 10000 + t.ID
}
func policyTableRuleCommand(verb string, t PolicyTable) Command {
	if !t.NextHop && !t.Force {
		return policyRuleCommand(verb, t.ID)
	}
	// Explicit next hops run before the optional main-specific lookup (840),
	// provider selection (850), and client default steering. Other marks retain
	// their existing preference behavior.
	return cmd("ip", "-4", "rule", verb, "priority", strconv.Itoa(policyTablePriority(t)), "fwmark", policyTableMark(t)+"/0xffffffff", "table", strconv.Itoa(t.ID), "protocol", "242")
}
func matchesPolicyTableRule(row map[string]any, t PolicyTable) bool {
	if !t.NextHop && !t.Force {
		return matchesPolicyRule(row, t.ID)
	}
	// Reuse the exact normal-rule validator after translating only the expected
	// priority and mark. Masks, attributes and protocol remain strictly checked.
	if jsonNumber(row["priority"]) != uint64(policyTablePriority(t)) || jsonNumber(row["fwmark"]) != jsonNumber(policyTableMark(t)) {
		return false
	}
	normalized := map[string]any{}
	for k, v := range row {
		normalized[k] = v
	}
	normalized["priority"] = 10000 + t.ID
	normalized["fwmark"] = policyMark(t.ID)
	return matchesPolicyRule(normalized, t.ID)
}

// Reordering may move an inline table handle. Permit only the exact derived
// route/selector commands, not arbitrary network reconciliation, in automatic
// Source NAT reorder and ASN-refresh transactions.
func sourceNATNextHopStepAllowed(step Step, old, next Config) bool {
	allowed := map[string]bool{}
	key := func(c Command) string { raw, _ := json.Marshal(c); return string(raw) }
	for _, c := range []Config{old, next} {
		for _, t := range allPolicyTables(c) {
			if !t.NextHop {
				continue
			}
			for _, verb := range []string{"add", "replace", "del"} {
				for _, r := range tableRoutes(t) {
					allowed[key(r.command(verb))] = true
				}
				if verb != "replace" {
					allowed[key(policyTableRuleCommand(verb, t))] = true
				}
			}
		}
	}
	return allowed[key(step.Do)] && allowed[key(step.Undo)]
}

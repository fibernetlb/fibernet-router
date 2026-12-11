package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestLiveRoutingRuleImportReadOnly(t *testing.T) {
	path := os.Getenv("NATDECK_ROUTE_RULE_IMPORT")
	if path == "" {
		t.Skip("explicit read-only audit")
	}
	before, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var current, next Config
	if json.Unmarshal(before, &current) != nil || json.Unmarshal(data, &next) != nil {
		t.Fatal("invalid config")
	}
	if len(next.RoutingRules) != 305 || len(next.PolicyTables)-len(current.PolicyTables) != 78 {
		t.Fatal("incomplete import")
	}
	e := &Engine{Dir: "/var/lib/natdeck", Current: current, Run: execute, ManageFRR: true}
	plan, err := e.plan(next)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	tables := routingTableIndex(next)
	for _, rule := range next.RoutingRules {
		_, state := runtimeRoutingRule(next, rule, tables)
		if rule.Disabled {
			counts["disabled"]++
		} else if state.Active {
			counts["active"]++
		} else {
			counts["inactive"]++
		}
	}
	if counts["disabled"] != 8 || counts["active"] == 0 || counts["inactive"] == 0 {
		t.Fatal(counts)
	}
	if !same(current.SourceNATRules, next.SourceNATRules) || !same(current.PolicyRules, next.PolicyRules) || !same(current.Routes, next.Routes) || !same(current.VLANs, next.VLANs) || !same(current.Addresses, next.Addresses) {
		t.Fatal("import changed unrelated configuration")
	}
	for _, step := range plan.Steps {
		if (len(step.Do.Args) > 0 && (step.Do.Args[0] == "systemctl" || step.Do.Args[0] == "vtysh")) || strings.Contains(step.Description, "Create VLAN") || strings.Contains(step.Description, "Add IPv4 address") {
			t.Fatal("unexpected scope", step.Description)
		}
	}
	after, _ := os.ReadFile("/var/lib/natdeck/config.json")
	if string(after) != string(before) {
		t.Fatal("read-only audit changed production")
	}
	t.Logf("PASS: imported rules=%d tables=78 active=%d inactive=%d disabled=%d planned steps=%d; no runtime changes executed", len(next.RoutingRules), counts["active"], counts["inactive"], counts["disabled"], len(plan.Steps))
}

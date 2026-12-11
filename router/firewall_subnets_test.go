package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFirewallSubnetsValidation(t *testing.T) {
	base := FirewallRule{Name: "Subnet filter", Protocol: "any", Sources: []string{"100.100.100.0/22"}, Destinations: []string{"203.0.113.0/24"}, SourceExcludedSubnets: []string{"100.100.100.5/32"}, DestinationExcludedSubnets: []string{"203.0.113.53/32"}}
	if err := validateFirewall(Config{FirewallRules: []FirewallRule{base}}); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"sources", "destinations", "sourceExcludedSubnets", "destinationExcludedSubnets"} {
		for _, bad := range []string{"100.100.100.5/24", "::/0", "203.0.113.0/24; accept", "not-a-subnet"} {
			b, _ := json.Marshal(base)
			var doc map[string]any
			_ = json.Unmarshal(b, &doc)
			doc[field] = []string{bad}
			b, _ = json.Marshal(doc)
			var r FirewallRule
			_ = json.Unmarshal(b, &r)
			if validateFirewall(Config{FirewallRules: []FirewallRule{r}}) == nil {
				t.Fatalf("accepted invalid %s %q", field, bad)
			}
		}
	}
	base.Protocol = "tcp"
	base.DestinationPort = 0
	if err := validateFirewall(Config{FirewallRules: []FirewallRule{base}}); err != nil {
		t.Fatal(err)
	}
	base.Protocol = "any"
	base.DestinationPort = 443
	if validateFirewall(Config{FirewallRules: []FirewallRule{base}}) == nil {
		t.Fatal("Any protocol accepted a transport port")
	}
}

func TestFirewallSubnetRenderAndUnion(t *testing.T) {
	original := FirewallRule{Name: "Filter", Protocol: "udp", DestinationPort: 443}
	if got := firewallNFT(Config{FirewallRules: []FirewallRule{original}}); got != "  udp dport 443 counter drop comment \"Firewall: Filter\"\n" {
		t.Fatalf("legacy rule changed: %s", got)
	}
	edited := original
	edited.Sources = []string{"100.100.0.0/16", "100.100.100.0/22"}
	edited.Destinations = []string{"203.0.113.0/24"}
	edited.SourceExcludedSubnets = []string{"100.100.100.5/32"}
	edited.DestinationExcludedSubnets = []string{"203.0.113.53/32"}
	got := firewallNFT(Config{FirewallRules: []FirewallRule{edited}})
	for _, want := range []string{"ip saddr { 100.100.0.0/16 }", "ip daddr { 203.0.113.0/24 }", "ip saddr != { 100.100.100.5/32 }", "ip daddr != { 203.0.113.53/32 }", "udp dport 443 counter drop"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, " accept") {
		t.Fatal("exclusions must skip this rule, not accept traffic globally")
	}
	u := guardUnion(Config{FirewallRules: []FirewallRule{original}}, Config{FirewallRules: []FirewallRule{edited}})
	if len(u.FirewallRules) != 2 {
		t.Fatal("subnet edits lost old protection during the rollback window")
	}
	edited.Comment = "Note only"
	edited.PrefixComments = map[string]map[string]string{"sources": {"100.100.0.0/16": "Clients"}}
	if len(guardUnion(Config{FirewallRules: []FirewallRule{edited}}, Config{FirewallRules: []FirewallRule{edited}}).FirewallRules) != 1 {
		t.Fatal("identical filters not deduplicated")
	}
	edited.Protocol = "any"
	edited.DestinationPort = 0
	if strings.Contains(firewallNFT(Config{FirewallRules: []FirewallRule{edited}}), "dport") {
		t.Fatal("Any protocol still matched a port")
	}
	edited.Protocol = "tcp"
	if !strings.Contains(firewallNFT(Config{FirewallRules: []FirewallRule{edited}}), "meta l4proto tcp") {
		t.Fatal("Any TCP port lost TCP protocol match")
	}
}

func TestKernelFirewallSubnetsRollback(t *testing.T) {
	e := kernelEngine(t)
	original := Config{FirewallRules: []FirewallRule{{Name: "Subnet filter", Protocol: "any", Sources: []string{"0.0.0.0/0"}, Destinations: []string{"203.0.113.0/24"}, SourceExcludedSubnets: []string{"100.100.0.0/16", "100.100.100.0/22"}, DestinationExcludedSubnets: []string{"203.0.113.53/32"}}}}
	if _, err := e.apply(original); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	saved := mustRun(t, cmd("nft", "-s", "list", "table", "inet", guardTableName))
	raw, _ := json.Marshal(original)
	var next Config
	_ = json.Unmarshal(raw, &next)
	next.FirewallRules[0].SourceExcludedSubnets = []string{"192.0.2.0/24"}
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if got := mustRun(t, cmd("nft", "-s", "list", "table", "inet", guardTableName)); got != saved {
		t.Fatal("subnet/exclusion rollback changed the original firewall")
	}
}

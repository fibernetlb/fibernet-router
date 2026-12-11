package main

import (
	"strings"
	"testing"
	"time"
)

func TestQoSPriorityMultipleEntries(t *testing.T) {
	p := defaultQoS()
	p.PrioritySubnets = nil
	p.PriorityRules = []QoSPriorityRule{{Name: "Web", TransportMatch: TransportMatch{Protocol: "tcp,udp", SourcePorts: "40000-50000", DestinationPorts: "443,8443"}, ASNMatch: ASNMatch{SourceStaticSubnets: []string{"100.100.100.0/22"}, DestinationAddressLists: []string{"Servers"}, DestinationExcludedSubnets: []string{"203.0.113.99/32"}}}, {Name: "ICMP", TransportMatch: TransportMatch{Protocol: "icmp"}}, {Name: "Off", Disabled: true, TransportMatch: TransportMatch{Protocol: "gre"}}}
	if err := validateQoS(p); err != nil {
		t.Fatal(err)
	}
	c := Config{AddressLists: []AddressList{{Name: "Servers", Subnets: []string{"203.0.113.0/24"}}}}
	resolved, err := resolveQoSPriority(p, c)
	if err != nil {
		t.Fatal(err)
	}
	text := qosPriorityNFT(resolved)
	for _, token := range []string{"ip daddr { 100.100.100.0/22 }", "ip saddr { 203.0.113.0/24 }", "ip saddr != { 203.0.113.99/32 }", "meta l4proto { tcp, udp } th sport { 443, 8443 } th dport { 40000-50000 }", "meta l4proto icmp"} {
		if !strings.Contains(text, token) {
			t.Fatal(token, text)
		}
	}
	if strings.Contains(text, "gre") || strings.Contains(text, "@priority_clients") {
		t.Fatal("disabled or legacy match leaked", text)
	}
	if len(p.PriorityRules[0].DestinationStaticSubnets) != 0 {
		t.Fatal("resolution mutated stored static entries")
	}
	c.AddressLists[0].Disabled = true
	resolved, err = resolveQoSPriority(p, c)
	if err != nil || !resolved.PriorityRules[0].Disabled || strings.Contains(qosPriorityNFT(resolved), "Web") {
		t.Fatal("disabled positive list broadened into any", err)
	}
	if _, err = resolveQoSPriority(p, Config{}); err == nil {
		t.Fatal("missing list accepted")
	}
}

func TestQoSPriorityValidation(t *testing.T) {
	for _, r := range []QoSPriorityRule{{Name: "Empty"}, {Name: "Bad port", TransportMatch: TransportMatch{Protocol: "icmp", DestinationPorts: "443"}}, {Name: "Injection", TransportMatch: TransportMatch{Protocol: "tcp;flush ruleset"}}, {Name: "Bad CIDR", ASNMatch: ASNMatch{DestinationStaticSubnets: []string{"203.0.113.1/24"}}}, {Name: "Unresolved", ASNMatch: ASNMatch{DestinationASNs: []uint32{13335}}}, {Name: "Empty snapshot", ASNMatch: ASNMatch{DestinationASNs: []uint32{13335}, DestinationASNResolvedAt: time.Now().UTC().Format(time.RFC3339)}}} {
		if validateQoSPriorityRules([]QoSPriorityRule{r}) == nil {
			t.Fatal("invalid priority entry accepted", r.Name)
		}
	}
	r := QoSPriorityRule{Name: "ASN and static", ASNMatch: ASNMatch{DestinationASNs: []uint32{13335}, DestinationASNResolvedAt: time.Now().UTC().Format(time.RFC3339), DestinationASNPrefixes: []string{"203.0.113.0/24"}, DestinationStaticSubnets: []string{"198.51.100.0/24"}}}
	if err := validateQoSPriorityRules([]QoSPriorityRule{r}); err != nil {
		t.Fatal(err)
	}
	if text := qosPriorityNFT(QoSProfile{PriorityRules: []QoSPriorityRule{r}}); !strings.Contains(text, "198.51.100.0/24") || !strings.Contains(text, "203.0.113.0/24") {
		t.Fatal("ASN refresh discarded static prefixes", text)
	}
}

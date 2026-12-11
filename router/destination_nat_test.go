package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func destinationNATFixture() Config {
	return Config{DestinationNATRules: []DestinationNATRule{{Name: "Web service", Ingress: []string{"wan"}, Destinations: []string{"203.0.113.10/32"}, ToAddress: "192.0.2.2", ToPort: 443, TransportMatch: TransportMatch{Protocol: "tcp,udp", DestinationPorts: "8443"}}}}
}
func TestDestinationNATValidationAndRendering(t *testing.T) {
	c := destinationNATFixture()
	if err := validateDestinationNAT(c); err != nil {
		t.Fatal(err)
	}
	preview, err := previewConfig(c, Config{})
	if err != nil || preview["destinationNatNft"] != destinationNATNFT(c) {
		t.Fatal("DNAT preview differs from applied rules", err)
	}
	for _, edit := range []func(*DestinationNATRule){func(r *DestinationNATRule) { r.ToAddress = "127.0.0.1" }, func(r *DestinationNATRule) { r.ToPort = 65536 }, func(r *DestinationNATRule) { r.Protocol = "icmp" }, func(r *DestinationNATRule) { r.Ingress = nil }, func(r *DestinationNATRule) { r.Destinations = nil }, func(r *DestinationNATRule) { r.Destinations = []string{"0.0.0.0/0"}; r.DestinationPorts = "22" }} {
		bad := destinationNATFixture()
		edit(&bad.DestinationNATRules[0])
		if err := validateDestinationNAT(bad); err == nil {
			t.Fatal("invalid rule accepted", bad)
		}
	}
	nft := destinationNATNFT(c)
	for _, want := range []string{"dnat to 192.0.2.2:443", "ct mark set 0x4e4600fe", "meta mark set 0x4e470000", "ct direction reply", "meta l4proto { tcp, udp }"} {
		if !strings.Contains(nft, want) {
			t.Fatal(want, nft)
		}
	}
	c.Interfaces = []InterfaceState{{Name: "wan", Disabled: true}}
	if strings.Contains(destinationNATNFT(c), "dnat to") {
		t.Fatal("disabled interface still matches")
	}
	c.Interfaces = nil
	c.DestinationNATRules[0].Disabled = true
	if strings.Contains(destinationNATNFT(c), "dnat to") {
		t.Fatal("disabled rule still matches")
	}
}
func TestDestinationNATAddressListResolution(t *testing.T) {
	c := destinationNATFixture()
	c.AddressLists = []AddressList{{Name: "WAN IPs", Subnets: []string{"203.0.113.10/32"}}, {Name: "Skip", Subnets: []string{"198.51.100.9/32"}}}
	r := &c.DestinationNATRules[0]
	r.DestinationAddressLists = []string{"WAN IPs"}
	r.DestinationStaticSubnets = []string{"203.0.113.11/32"}
	r.SourceExcludedAddressLists = []string{"Skip"}
	if err := validateAddressLists(c); err != nil {
		t.Fatal(err)
	}
	nft := destinationNATNFT(c)
	if !strings.Contains(nft, "203.0.113.11") || !strings.Contains(nft, "ip saddr != { 198.51.100.9/32 }") {
		t.Fatal(nft)
	}
	r.DestinationStaticSubnets = nil
	c.AddressLists[0].Disabled = true
	if strings.Contains(destinationNATNFT(c), "dnat to") {
		t.Fatal("disabled destination list widened match")
	}
}
func TestDestinationNATAnyInterfaceMatching(t *testing.T) {
	c := destinationNATFixture()
	r := &c.DestinationNATRules[0]
	r.AnyIngress = true
	r.Ingress = nil
	c.VRFs = []VRF{{Name: "vrf-isp", Table: 1101}}
	c.Interfaces = []InterfaceState{{Name: "wan", VRF: "vrf-isp"}}
	if err := validateDestinationNAT(c); err != nil {
		t.Fatal(err)
	}
	nft := destinationNATNFT(c)
	match := ""
	for _, line := range strings.Split(nft, "\n") {
		if strings.Contains(line, "counter jump translate_") {
			match = line
		}
	}
	if match == "" || strings.Contains(match, "iifname") {
		t.Fatal("DNAT still restricts the incoming interface", nft)
	}
	if !strings.Contains(nft, "ct mark set 0x4e46044d") || !strings.Contains(nft, "ct mark set 0x4e4600fe") {
		t.Fatal("automatic reply contexts missing", nft)
	}
	r.Ingress = []string{"wan"}
	if err := validateDestinationNAT(c); err == nil {
		t.Fatal("mixed explicit/any selection accepted")
	}
}
func TestKernelDestinationNATLifecycleAndOwnership(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "link", "add", "wan", "type", "dummy"))
	mustRun(t, cmd("ip", "link", "set", "wan", "up"))
	c := destinationNATFixture()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustRun(t, cmd("nft", "list", "table", "ip", destinationNATTable)), "dnat to") {
		t.Fatal("missing DNAT")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-4", "rule", "show")); strings.Contains(out, "830:") || strings.Contains(out, "820:") {
		t.Fatal("selectors not rolled back", out)
	}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if _, err := e.plan(e.Current); err != nil {
		t.Fatal(err)
	}
	if err := e.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	disabled := e.Current
	disabled.DestinationNATRules = append([]DestinationNATRule{}, disabled.DestinationNATRules...)
	disabled.DestinationNATRules[0].Disabled = true
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mustRun(t, cmd("nft", "list", "tables")), destinationNATTable) {
		t.Fatal("disabled mapping retained an active hook")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	mustRun(t, cmd("ip", "rule", "add", "priority", "830", "table", "main"))
	if _, err := e.plan(e.Current); err == nil {
		t.Fatal("foreign selector adopted")
	}
}
func TestReviewDestinationNATInstallReadOnly(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_DESTINATION_NAT") != "1" {
		t.Skip("explicit read-only production review required")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.DestinationNATRules) > 0 {
		t.Fatal("expected no live DNAT settings before installation")
	}
	e := &Engine{Current: c, Dir: "/var/lib/natdeck", Run: execute}
	p, err := e.plan(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Steps {
		if s.Description != "Protect forwarding before network changes" {
			t.Fatal("unexpected reconciliation", s.Description)
		}
	}
	fmt.Println("READ-ONLY PASS: installed settings require no Destination NAT, route, NAT, BGP or interface changes")
}

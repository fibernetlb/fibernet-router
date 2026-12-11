package main

import (
	"strings"
	"testing"
)

func TestTorchNATAliasesAndScope(t *testing.T) {
	c := sourceNATFixture()
	r := torchRequest{Interface: "wan0", Address: "100.108.184.3", Protocol: "tcp", Port: 443, IncludeNAT: true}
	resolved, err := resolveTorchNAT(c, r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(resolved.CaptureAddresses, ",") != "100.108.184.3,95.214.212.100" || len(resolved.NATMappings) != 1 || resolved.InterfaceRole != "internet" || resolved.SharedPublicIP {
		t.Fatalf("unexpected NAT query: %+v", resolved)
	}
	filter := torchFilter(resolved)
	if !strings.Contains(filter, "host 100.108.184.3 or host 95.214.212.100") || !strings.Contains(filter, "port 443") {
		t.Fatal(filter)
	}
	r.Interface = "lan0"
	r.Address = "95.214.212.100"
	resolved, err = resolveTorchNAT(c, r)
	if err != nil || !strings.Contains(strings.Join(resolved.CaptureAddresses, ","), "100.108.184.3/32") || resolved.InterfaceRole != "client" {
		t.Fatal(resolved, err)
	}
	r.Interface = "other0"
	resolved, err = resolveTorchNAT(c, r)
	if err != nil || len(resolved.NATMappings) != 0 || len(resolved.CaptureAddresses) != 1 {
		t.Fatal("unrelated interface expanded", resolved, err)
	}
	r.Interface = "wan0"
	r.IncludeNAT = false
	resolved, err = resolveTorchNAT(c, r)
	if err != nil || len(resolved.NATMappings) != 0 || len(resolved.CaptureAddresses) != 0 {
		t.Fatal("disabled NAT matching expanded", resolved, err)
	}
	c.SourceNATRules[0].Disabled = true
	r.IncludeNAT = true
	resolved, err = resolveTorchNAT(c, r)
	if err != nil || len(resolved.NATMappings) != 0 {
		t.Fatal("disabled mapping included", resolved, err)
	}
}
func TestTorchNATDisjointEgressAndSharedPublic(t *testing.T) {
	c := sourceNATFixture()
	c.SourceNATRules[0].Egress = []string{"wan0"}
	second := c.SourceNATRules[0]
	second.Name = "Other ISP"
	second.PublicIP = "95.214.212.101"
	second.Egress = []string{"wan1"}
	c.SourceNATRules = append(c.SourceNATRules, second)
	r, err := resolveTorchNAT(c, torchRequest{Interface: "wan1", Address: "100.108.184.3", IncludeNAT: true})
	if err != nil || strings.Contains(strings.Join(r.CaptureAddresses, ","), "95.214.212.100") || !strings.Contains(strings.Join(r.CaptureAddresses, ","), "95.214.212.101") {
		t.Fatal("wrong egress mapping selected", r, err)
	}
	c.SourceNATRules[0].Source = "100.108.184.0/24"
	r, err = resolveTorchNAT(c, torchRequest{Interface: "wan0", Address: "100.108.184.3", IncludeNAT: true})
	if err != nil || !r.SharedPublicIP || strings.Contains(strings.Join(r.CaptureAddresses, ","), "100.108.184.0/24") {
		t.Fatal("private query widened or shared public hidden", r, err)
	}
}
func TestTorchClientNATScope(t *testing.T) {
	c := sourceNATFixture()
	r, err := resolveTorchNAT(c, torchRequest{Interface: "lan0", Address: "100.108.184.3", IncludeNAT: true})
	if err != nil || strings.Join(r.CaptureAddresses, ",") != "100.108.184.3" || len(r.NATMappings) != 1 {
		t.Fatal("client filter includes unrelated public-IP traffic", r, err)
	}
	r, err = resolveTorchNAT(c, torchRequest{Interface: "lan0", Address: "95.214.212.100", IncludeNAT: true})
	if err != nil || strings.Join(r.CaptureAddresses, ",") != "100.108.184.3/32" {
		t.Fatal("public alias did not resolve to private client-side scope", r, err)
	}
	r, err = resolveTorchNAT(c, torchRequest{Interface: "lan0", Address: "95.214.212.0/24", IncludeNAT: true})
	if err != nil || len(r.CaptureAddresses) != 2 {
		t.Fatal("explicit public subnet scope was lost", r, err)
	}
}

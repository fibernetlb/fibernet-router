package main

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestReviewAnyInterfaceDNATProduction(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_ANY_DNAT") != "1" {
		t.Skip("explicit read-only production review required")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var old, next Config
	if err = json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &next); err != nil {
		t.Fatal(err)
	}
	changed := false
	for i := range next.DestinationNATRules {
		r := &next.DestinationNATRules[i]
		if r.Name == "95.214.212.255 to 10.10.0.2" {
			r.AnyIngress = true
			r.Ingress = nil
			changed = true
		}
	}
	if !changed {
		t.Fatal("expected saved public redirect")
	}
	e := &Engine{Current: old, Run: execute, Dir: "/var/lib/natdeck"}
	baseline, err := e.plan(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range baseline.Steps {
		if s.Description != "Protect forwarding before network changes" {
			t.Fatal("unexpected baseline change", s.Description)
		}
	}
	plan, err := e.plan(next)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range plan.Steps {
		if s.Description != "Protect forwarding before network changes" && s.Description != "Update Destination NAT mappings" {
			t.Fatal("unrelated activation step", s.Description)
		}
	}
	if plan.SourceNATNFT != baseline.SourceNATNFT || plan.PolicyNFT != baseline.PolicyNFT || plan.FRR != baseline.FRR || plan.NFT != baseline.NFT {
		t.Fatal("unrelated routing or NAT output changed")
	}
	fmt.Println("READ-ONLY PASS: current settings preserved; any-interface redirect requires only its DNAT table update")
}

package main

import (
	"strings"
	"testing"
)

func inactiveReturnFixture() Config {
	c := connectedNATVLANFixture()
	c.Addresses[0].CIDR = "10.10.0.1/30"
	c.SourceNATRules[0].Name = "LanCache"
	c.SourceNATRules[0].Sources = []string{"192.168.254.14/32"}
	c.Routes = []Route{{Destination: "192.168.0.0/16", Gateway: "10.10.0.2", Interface: "eth0.10", Metric: 100}}
	return c
}
func TestMissingReturnSuspendsEnabledNATAndPolicy(t *testing.T) {
	c := inactiveReturnFixture()
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	if len(activePolicy(c)) != 1 || !strings.Contains(sourceNATNFT(c), "LanCache") {
		t.Fatal("initial rule inactive")
	}
	c.Routes = nil
	if err := validate(c); err != nil {
		t.Fatal("missing runtime dependency prevented saving", err)
	}
	if c.SourceNATRules[0].Disabled || len(activePolicy(c)) != 0 || strings.Contains(sourceNATNFT(c), "LanCache") {
		t.Fatal("inactive rule still translates or routes, or saved switch changed")
	}
	if !strings.Contains(inactiveReturnPolicies(c)["LanCache"], "192.168.254.14/32") {
		t.Fatal("missing inactive reason")
	}
	c.Routes = []Route{{Destination: "192.168.0.0/16", Gateway: "10.10.0.2", Interface: "eth0.10", Metric: 100}}
	if len(activePolicy(c)) != 1 || !strings.Contains(sourceNATNFT(c), "LanCache") || len(inactiveReturnPolicies(c)) != 0 {
		t.Fatal("return restoration did not reactivate rule")
	}
	c.Routes[0].Disabled = true
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	if len(activePolicy(c)) != 0 || strings.Contains(sourceNATNFT(c), "LanCache") {
		t.Fatal("disabled return route did not suspend")
	}
	// Invalid syntax/context and wrong-interface return paths remain errors.
	c.Routes[0].Disabled = false
	c.Routes[0].Interface = "eth0.20"
	if validate(c) == nil {
		t.Fatal("wrong-interface return path accepted")
	}
	c = inactiveReturnFixture()
	c.Routes = nil
	c.SourceNATRules[0].RoutingVRF = "missing"
	if validate(c) == nil {
		t.Fatal("unknown VRF accepted")
	}
}
func TestKernelMissingReturnDeletionRestoreRollback(t *testing.T) {
	e := kernelEngine(t)
	c := inactiveReturnFixture()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	next := copyVRFConfig(c)
	next.Routes = nil
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("nft", "-s", "list", "table", "ip", sourceNATTable)); strings.Contains(out, "LanCache") {
		t.Fatal("inactive NAT remains in kernel")
	}
	if out := mustRun(t, cmd("ip", "-4", "route", "show", "table", "1101", "192.168.254.14/32")); strings.TrimSpace(out) != "" {
		t.Fatal("inactive VRF return remains", out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("nft", "-s", "list", "table", "ip", sourceNATTable)); !strings.Contains(out, "LanCache") {
		t.Fatal("rollback did not restore NAT")
	}
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	restart := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restart.restoreManaged(); err != nil {
		t.Fatal("inactive restart failed", err)
	}
	if _, err := restart.apply(c); err != nil {
		t.Fatal("restored route failed", err)
	}
	if out := mustRun(t, cmd("nft", "-s", "list", "table", "ip", sourceNATTable)); !strings.Contains(out, "LanCache") {
		t.Fatal("restoring route failed to reactivate NAT")
	}
}

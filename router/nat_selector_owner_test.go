package main

import (
	"strings"
	"testing"
)

func TestDestinationNATRecognizesOnlySavedNextHopSelector(t *testing.T) {
	c := sourceNextHopFixture()
	row := map[string]any{"priority": 830, "src": "all", "fwmark": "0x4e467530", "table": "30000", "protocol": "242"}
	if !ownsSourceNATNextHopSelector(c, row) {
		t.Fatal("committed next-hop selector rejected")
	}
	for _, change := range []func(map[string]any){func(r map[string]any) { r["protocol"] = 249 }, func(r map[string]any) { r["table"] = 30001 }, func(r map[string]any) { r["fwmark"] = "0x4e467531" }, func(r map[string]any) { r["fwmask"] = "0xffff0000" }, func(r map[string]any) { r["src"] = "192.0.2.0/24" }, func(r map[string]any) { r["priority"] = 831 }} {
		bad := map[string]any{}
		for k, v := range row {
			bad[k] = v
		}
		change(bad)
		if ownsSourceNATNextHopSelector(c, bad) {
			t.Fatal("foreign/modified selector accepted", bad)
		}
	}
	if ownsSourceNATNextHopSelector(Config{}, row) {
		t.Fatal("unsaved selector accepted")
	}
	c.SourceNATRules[0].Disabled = true
	if ownsSourceNATNextHopSelector(c, row) {
		t.Fatal("disabled rule claims active selector")
	}
}
func TestKernelDestinationNATAndNextHopSelectorCoexist(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "link", "add", "lan0", "type", "dummy"))
	mustRun(t, cmd("ip", "link", "set", "lan0", "up"))
	c := sourceNextHopFixture()
	c.DestinationNATRules = destinationNATFixture().DestinationNATRules
	c.DestinationNATRules[0].Ingress = []string{"eth0"}
	if _, err := e.apply(c); err != nil {
		t.Fatal("initial combined apply", err)
	}
	keepForTest(t, e)
	if _, err := e.plan(e.Current); err != nil {
		t.Fatal("saved next hop conflicts with DNAT", err)
	}
	if err := e.restoreManaged(); err != nil {
		t.Fatal("boot restore", err)
	}
	c = e.Current
	c.SourceNATRules = append([]SourceNATRule(nil), c.SourceNATRules...)
	c.SourceNATRules[0].NextHop = "10.22.60.3"
	if _, err := e.apply(c); err != nil {
		t.Fatal("edit next hop", err)
	}
	keepForTest(t, e)
	foreign := PolicyTable{ID: 30001, NextHop: true}
	mustRun(t, policyTableRuleCommand("add", foreign))
	if _, err := e.plan(e.Current); err == nil || !strings.Contains(err.Error(), "unowned rule") {
		t.Fatal("foreign next-hop-shaped selector accepted", err)
	}
	mustRun(t, policyTableRuleCommand("del", foreign))
	c = e.Current
	c.SourceNATRules = append([]SourceNATRule(nil), c.SourceNATRules...)
	c.SourceNATRules[0].Disabled = true
	if _, err := e.apply(c); err != nil {
		t.Fatal("disable next hop", err)
	}
	keepForTest(t, e)
	if _, err := e.plan(e.Current); err != nil {
		t.Fatal("disabled next-hop plan", err)
	}
	if !strings.Contains(mustRun(t, cmd("nft", "list", "table", "ip", destinationNATTable)), "dnat to") {
		t.Fatal("next-hop disable damaged DNAT")
	}
	c = e.Current
	c.SourceNATRules = append([]SourceNATRule(nil), c.SourceNATRules...)
	c.SourceNATRules[0].Disabled = false
	if _, err := e.apply(c); err != nil {
		t.Fatal("re-enable next hop", err)
	}
	keepForTest(t, e)
	if err := e.restoreManaged(); err != nil {
		t.Fatal("re-enabled restore", err)
	}
}

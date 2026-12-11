package main

import (
	"net/netip"
	"strings"
	"testing"
)

func directlyConnectedPolicyFixture() Config {
	c := vrfPolicyFixture()
	c.Routes = nil
	c.Addresses = []Address{{Interface: "lan0", CIDR: "10.12.14.1/30"}}
	c.PolicyRules[0].Sources = []string{"10.12.14.2/32"}
	return c
}
func TestVRFPolicyConnectedClientReturn(t *testing.T) {
	c := directlyConnectedPolicyFixture()
	rows, err := vrfPolicyReturns(c, c.PolicyRules[0])
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	r := rows[0]
	if r.Gateway != "" || r.Interface != "lan0" || r.Prefix != "10.12.14.2/32" {
		t.Fatal(r)
	}
	text := strings.Join(r.command("add").Args, " ")
	if strings.Contains(text, "via") || !strings.Contains(text, "dev lan0 scope link") {
		t.Fatal(text)
	}
	c.PolicyRules[0].Ingress = "old0"
	if _, err := vrfPolicyReturns(c, c.PolicyRules[0]); err == nil || !strings.Contains(err.Error(), "select that client ingress") {
		t.Fatal("wrong copied ingress accepted", err)
	}
	c = directlyConnectedPolicyFixture()
	c.Addresses[0].Disabled = true
	if _, err := vrfPolicyReturns(c, c.PolicyRules[0]); err == nil {
		t.Fatal("disabled address supplied a return path")
	}
	c = directlyConnectedPolicyFixture()
	c.Interfaces = []InterfaceState{{Name: "lan0", Disabled: true}}
	if _, err := vrfPolicyReturns(c, c.PolicyRules[0]); err == nil {
		t.Fatal("disabled interface supplied a return path")
	}
	c = directlyConnectedPolicyFixture()
	c.Interfaces = []InterfaceState{{Name: "lan0", VRF: "vrf-farahnet"}}
	if _, err := vrfPolicyReturns(c, c.PolicyRules[0]); err == nil {
		t.Fatal("VRF-attached address used as main-table return path")
	}
	c = directlyConnectedPolicyFixture()
	c.PolicyRules[0].Sources = []string{"10.12.14.0/24"}
	if _, err := vrfPolicyReturns(c, c.PolicyRules[0]); err == nil {
		t.Fatal("connected subnet covered an oversized source prefix")
	}
}
func TestConnectedReturnLongestPrefix(t *testing.T) {
	c := directlyConnectedPolicyFixture()
	source := netip.MustParsePrefix("10.12.14.2/32")
	c.Routes = []Route{{Destination: "10.0.0.0/8", Gateway: "10.10.0.2", Interface: "old0", Metric: 100}}
	iface, gw, ok := mainClientReturnPath(c, source)
	if !ok || iface != "lan0" || gw != "" {
		t.Fatal(iface, gw, ok)
	}
	c.Routes = append(c.Routes, Route{Destination: "10.12.14.2/32", Gateway: "10.10.0.2", Interface: "old0", Metric: 100})
	if _, err := vrfPolicyReturns(c, c.PolicyRules[0]); err == nil {
		t.Fatal("more-specific return route through another interface ignored")
	}
}
func TestKernelConnectedVRFReturnRoute(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "addr", "add", "10.12.14.1/30", "dev", "eth0"))
	c := directlyConnectedPolicyFixture()
	c.Addresses[0].Interface = "eth0"
	c.PolicyRules[0].Ingress = "eth0"
	rows, err := vrfPolicyReturns(c, c.PolicyRules[0])
	if err != nil {
		t.Fatal(err)
	}
	r := rows[0]
	mustRun(t, r.command("add"))
	mustRun(t, vrfPolicySelector("add", 1102))
	out := mustRun(t, cmd("ip", "-4", "route", "get", "10.12.14.2", "mark", "0x4e45044e"))
	_ = out
	route := mustRun(t, cmd("ip", "-j", "-4", "route", "show", "table", "1102", "exact", "10.12.14.2/32"))
	if !strings.Contains(route, `"scope":"link"`) || strings.Contains(route, `"gateway"`) {
		t.Fatal(route)
	}
	mustRun(t, r.command("del"))
	if remaining := mustRun(t, cmd("ip", "-j", "-4", "route", "show", "table", "1102")); strings.TrimSpace(remaining) != "[]" {
		t.Fatal("return-route cleanup failed", remaining)
	}
	_ = e
}

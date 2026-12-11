package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestBootDefaultKeepsInteractiveRollbackSafety(t *testing.T) {
	c := Config{ManagementAddress: &Address{Interface: "eth0", CIDR: "192.0.2.254/24"}, RouterDefaultRoute: &RouterDefaultRoute{Interface: "eth0", Gateway: "192.0.2.1"}}
	e := defaultRouteTestEngine()
	baseRun := e.Run
	e.Run = func(command Command) (string, error) {
		if strings.Contains(strings.Join(command.Args, " "), "addr show") {
			return `[{"addr_info":[{"local":"192.0.2.30","prefixlen":24}]}]`, nil
		}
		return baseRun(command)
	}
	// The OS's old gateway is the new committed management IP.
	if _, err := e.routerDefaultSteps(c); err == nil || !strings.Contains(err.Error(), "preserve the previous default") {
		t.Fatal("interactive safety guard lost", err)
	}
	e.restorePolicyOwner = &c
	steps, err := e.routerDefaultSteps(c)
	if err != nil || len(steps) != 1 {
		t.Fatal("committed boot default blocked by obsolete OS gateway", steps, err)
	}
	if !strings.Contains(strings.Join(steps[0].Do.Args, " "), "default via 192.0.2.1") {
		t.Fatal(steps)
	}
	c.RouterDefaultRoute.Gateway = "198.51.100.1"
	if _, err = e.routerDefaultSteps(c); err == nil {
		t.Fatal("invalid committed next hop accepted")
	}
	c.RouterDefaultRoute.Gateway = "192.0.2.1"
	e.Run = func(command Command) (string, error) {
		if strings.Contains(strings.Join(command.Args, " "), "route show") {
			return `[{"gateway":"192.0.2.254","dev":"eth0","protocol":"dhcp"}]`, nil
		}
		return `[{"addr_info":[{"local":"192.0.2.30","prefixlen":24}]}]`, nil
	}
	if _, err = e.routerDefaultSteps(c); err == nil {
		t.Fatal("boot replaced DHCP-owned default")
	}
}
func TestKernelBootDefaultReplacesObsoleteOSGateway(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "addr", "add", "192.0.2.30/24", "dev", "eth0"))
	mustRun(t, cmd("ip", "-4", "route", "add", "default", "via", "192.0.2.254", "dev", "eth0", "proto", "static"))
	c := Config{ManagementAddress: &Address{Interface: "eth0", CIDR: "192.0.2.254/24"}, RouterDefaultRoute: &RouterDefaultRoute{Interface: "eth0", Gateway: "192.0.2.1"}}
	e.Current = c
	if err := e.restoreManaged(); err != nil {
		t.Fatal("committed boot configuration failed", err)
	}
	raw := mustRun(t, cmd("ip", "-j", "-4", "route", "show", "table", "main", "exact", "0.0.0.0/0"))
	r, err := parseRouterDefault(raw)
	if err != nil || r == nil || r.Gateway != "192.0.2.1" || fmt.Sprint(r.Protocol) != "242" {
		t.Fatal(raw, err)
	}
	if e.Pending != nil || e.restorePolicyOwner != nil {
		t.Fatal("boot restore leaked restore mode or pending transaction")
	}
	// Confirm the former OS next-hop is now the router address.
	raw = mustRun(t, cmd("ip", "-j", "-4", "addr", "show", "dev", "eth0"))
	if !strings.Contains(raw, `"local":"192.0.2.254"`) {
		t.Fatal(raw)
	}
}

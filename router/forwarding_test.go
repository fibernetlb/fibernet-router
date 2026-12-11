package main

import (
	"strings"
	"testing"
)

// Exercise the FRR effect using namespace-local sysctl commands, without reading
// or reloading the host's FRR configuration or daemons.
func TestKernelFRRForwardingRollback(t *testing.T) {
	e := kernelEngine(t)
	e.ManageFRR = true
	cases := []struct {
		name         string
		config       Config
		applyForward string
	}{
		{"already forwarding", Config{NAT: NAT{Enabled: true, FirewallManaged: true, WAN: "eth0", LAN: "eth0", Subnets: []string{"192.168.20.0/24"}}}, "1"},
		{"BGP without managed forwarding", Config{BGP: BGP{Enabled: true, ASN: 65001, RouterID: "192.168.20.1"}}, "0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mustRun(t, cmd("sysctl", "-w", "net.ipv4.ip_forward=1"))
			mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf.all.send_redirects=1"))
			mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf.eth0.send_redirects=1"))
			steps, err := e.forwardingSteps(tc.config)
			if err != nil {
				t.Fatal(err)
			}
			if len(steps) == 0 {
				t.Fatal("missing forwarding rollback guard for FRR reload")
			}
			steps = append(steps, Step{Description: "Simulate FRR forwarding directive", Do: cmd("sysctl", "-w", "net.ipv4.ip_forward="+tc.applyForward), Undo: cmd("sysctl", "-w", "net.ipv4.ip_forward=0")})
			if _, err = e.applyPlanLocked(Plan{Steps: steps}, tc.config, e.Current); err != nil {
				t.Fatal(err)
			}
			if err = e.rollbackLocked(); err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(mustRun(t, cmd("sysctl", "-n", "net.ipv4.ip_forward"))); got != "1" {
				t.Fatalf("FRR rollback lost original kernel forwarding value: %s", got)
			}
			if tc.config.NAT.Enabled {
				for _, key := range []string{"net.ipv4.conf.all.send_redirects", "net.ipv4.conf.eth0.send_redirects"} {
					if got := strings.TrimSpace(mustRun(t, cmd("sysctl", "-n", key))); got != "1" {
						t.Fatalf("FRR rollback lost original %s: %s", key, got)
					}
				}
			}
		})
	}
}

func TestKernelPolicyRejectModifiedRoute(t *testing.T) {
	e, c := policyKernel(t)
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	mustRun(t, cmd("ip", "-4", "route", "replace", "table", "1100", "default", "via", "192.168.20.2", "dev", "eth0", "metric", "100", "proto", "242", "mtu", "1400"))
	before := mustRun(t, cmd("ip", "-j", "-4", "route", "show", "table", "1100"))
	if _, err := e.apply(c); err == nil {
		t.Fatal("modified route with external MTU was accepted")
	}
	if e.Pending != nil {
		t.Fatal("ownership failure started a transaction")
	}
	if after := mustRun(t, cmd("ip", "-j", "-4", "route", "show", "table", "1100")); after != before {
		t.Fatalf("ownership preflight changed routes: before %s, after %s", before, after)
	}
}

func TestKernelPolicyChangeEgressRollback(t *testing.T) {
	e, c := policyKernel(t)
	mustRun(t, cmd("ip", "link", "add", "eth1", "type", "dummy"))
	mustRun(t, cmd("ip", "link", "set", "eth1", "up"))
	mustRun(t, cmd("ip", "addr", "add", "192.168.20.3/24", "dev", "eth1"))
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	changed := copyPolicyConfig(e.Current)
	changed.PolicyTables[0].Interface = "eth1"
	if _, err := e.apply(changed); err != nil {
		t.Fatal("change egress with same gateway: ", err)
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.2 dev eth1") {
		t.Fatal("default did not move to eth1: ", out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal("rollback egress with same gateway: ", err)
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.2 dev eth0") || strings.Contains(out, "dev eth1") {
		t.Fatal("policy routes not restored to eth0: ", out)
	}
}

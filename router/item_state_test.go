package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLegacyItemsDefaultEnabled(t *testing.T) {
	var c Config
	legacy := `{"addresses":[{"interface":"eth0","cidr":"192.168.20.1/24"}],"routes":[{"destination":"10.50.0.0/16","gateway":"192.168.20.2","interface":"eth0","metric":100}],"bgp":{"neighbors":[{"address":"192.168.20.3","remoteAs":65002,"maxPrefixes":100}]}}`
	if err := json.Unmarshal([]byte(legacy), &c); err != nil {
		t.Fatal(err)
	}
	if c.Addresses[0].Disabled || c.Routes[0].Disabled || c.BGP.Neighbors[0].Disabled {
		t.Fatal("legacy records must remain enabled")
	}
	c.Addresses[0].Disabled = true
	c.Routes[0].Disabled = true
	c.BGP.Neighbors[0].Disabled = true
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var restored Config
	if err := json.Unmarshal(encoded, &restored); err != nil {
		t.Fatal(err)
	}
	if !restored.Addresses[0].Disabled || !restored.Routes[0].Disabled || !restored.BGP.Neighbors[0].Disabled {
		t.Fatal("disabled state did not survive serialization")
	}
}

func TestDisabledBGPNeighborNotRendered(t *testing.T) {
	c := BGP{Enabled: true, ASN: 65001, RouterID: "192.168.20.1", Neighbors: []Neighbor{
		{Address: "192.168.20.2", RemoteAS: 65002, Import: []string{"10.60.0.0/16"}, Export: []string{"10.61.0.0/16"}, MaxPrefixes: 100, Disabled: true},
		{Address: "192.168.20.3", RemoteAS: 65003, Import: []string{"10.70.0.0/16"}, Export: []string{"10.71.0.0/16"}, MaxPrefixes: 200},
	}}
	rendered := frrRules(c)
	for _, absent := range []string{"192.168.20.2", "10.60.0.0/16", "10.61.0.0/16"} {
		if strings.Contains(rendered, absent) {
			t.Fatalf("disabled peer leaked into FRR: %s", absent)
		}
	}
	for _, present := range []string{"neighbor 192.168.20.3 remote-as 65003", "neighbor 192.168.20.3 activate", "10.70.0.0/16", "10.71.0.0/16"} {
		if !strings.Contains(rendered, present) {
			t.Fatalf("enabled peer missing from FRR: %s", present)
		}
	}
	c.Neighbors[0].Disabled = false
	if !strings.Contains(frrRules(c), "neighbor 192.168.20.2 remote-as 65002") {
		t.Fatal("re-enabled peer not restored")
	}
}

func copyItemConfig(c Config) Config {
	c.Addresses = append([]Address{}, c.Addresses...)
	c.Routes = append([]Route{}, c.Routes...)
	return c
}

func assertKernelItems(t *testing.T, present bool) {
	t.Helper()
	addresses := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.10"))
	routes := mustRun(t, cmd("ip", "route", "show", "exact", "10.50.0.0/16"))
	if strings.Contains(addresses, "192.168.20.1/24") != present {
		t.Fatalf("address presence should be %v: %s", present, addresses)
	}
	if strings.Contains(routes, "via 192.168.20.2") != present {
		t.Fatalf("route presence should be %v: %s", present, routes)
	}
}

func TestKernelAddressRouteEnableDisable(t *testing.T) {
	e := kernelEngine(t)
	c := fixtureKernelConfig()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	assertKernelItems(t, true)
	disabled := copyItemConfig(e.Current)
	disabled.Addresses[0].Disabled = true
	disabled.Routes[0].Disabled = true
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	assertKernelItems(t, false)
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	assertKernelItems(t, true)
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if len(e.Current.Addresses) != 1 || !e.Current.Addresses[0].Disabled || len(e.Current.Routes) != 1 || !e.Current.Routes[0].Disabled {
		t.Fatal("disabling must retain both configured records")
	}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	assertKernelItems(t, true)
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	assertKernelItems(t, false)
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	assertKernelItems(t, true)
}

func TestKernelDisabledItemsStayAbsent(t *testing.T) {
	e := kernelEngine(t)
	c := fixtureKernelConfig()
	c.Addresses[0].Disabled = true
	c.Routes[0].Disabled = true
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	assertKernelItems(t, false)
	c = copyItemConfig(e.Current)
	c.Addresses[0].CIDR = "192.168.20.9/24"
	c.Routes[0].Gateway = "192.168.20.8"
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.10")); strings.Contains(out, "inet ") {
		t.Fatal("editing a disabled address installed it: " + out)
	}
	if out := mustRun(t, cmd("ip", "route", "show", "exact", "10.50.0.0/16")); strings.TrimSpace(out) != "" {
		t.Fatal("editing a disabled route installed it: " + out)
	}
	mustRun(t, cmd("ip", "link", "delete", "eth0.10"))
	restarted := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.10")); strings.Contains(out, "inet ") {
		t.Fatal("boot restore enabled a disabled address: " + out)
	}
	if out := mustRun(t, cmd("ip", "route", "show", "exact", "10.50.0.0/16")); strings.TrimSpace(out) != "" {
		t.Fatal("boot restore enabled a disabled route: " + out)
	}
	if !restarted.Current.Addresses[0].Disabled || !restarted.Current.Routes[0].Disabled {
		t.Fatal("boot restore discarded disabled state")
	}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal("repeat boot reconciliation: ", err)
	}
}

func TestKernelDisabledAddressOwnership(t *testing.T) {
	e := kernelEngine(t)
	c := fixtureKernelConfig()
	c.Addresses[0].Disabled = true
	c.Routes = nil
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	// Saving a disabled record grants no ownership over a later external address.
	mustRun(t, cmd("ip", "addr", "add", "192.168.20.1/24", "dev", "eth0.10"))
	c = copyItemConfig(e.Current)
	c.Addresses[0].Disabled = false
	if _, err := e.plan(c); err == nil {
		t.Fatal("re-enable would silently adopt an externally installed address")
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.10")); !strings.Contains(out, "192.168.20.1/24") {
		t.Fatal("preflight changed an unmanaged address")
	}
}

func TestKernelDisableAddressRetainedRouteGuard(t *testing.T) {
	e := kernelEngine(t)
	if _, err := e.apply(fixtureKernelConfig()); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c := copyItemConfig(e.Current)
	c.Addresses[0].Disabled = true
	if _, err := e.apply(c); err == nil || !strings.Contains(err.Error(), "gateway needs this address") {
		t.Fatalf("wanted retained route dependency error, got %v", err)
	}
	assertKernelItems(t, true)
	if e.Pending != nil || e.Current.Addresses[0].Disabled {
		t.Fatal("rejected change altered saved state or opened an apply transaction")
	}
}

func TestKernelDisableAddressExternalRouteGuard(t *testing.T) {
	e := kernelEngine(t)
	if _, err := e.apply(fixtureKernelConfig()); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	mustRun(t, cmd("ip", "route", "add", "10.80.0.0/16", "via", "192.168.20.5", "dev", "eth0.10", "proto", "static"))
	c := copyItemConfig(e.Current)
	c.Addresses[0].Disabled = true
	c.Routes[0].Disabled = true
	if _, err := e.apply(c); err == nil || !strings.Contains(err.Error(), "unmanaged route") {
		t.Fatalf("wanted external route dependency error, got %v", err)
	}
	assertKernelItems(t, true)
	if out := mustRun(t, cmd("ip", "route", "show", "exact", "10.80.0.0/16")); !strings.Contains(out, "192.168.20.5") {
		t.Fatal("rejected change removed external route: " + out)
	}
	if e.Pending != nil || e.Current.Addresses[0].Disabled || e.Current.Routes[0].Disabled {
		t.Fatal("rejected change altered saved state or opened an apply transaction")
	}
}

func TestKernelDisablePrimaryAddressSecondaryGuard(t *testing.T) {
	e := kernelEngine(t)
	if _, err := e.apply(fixtureKernelConfig()); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	mustRun(t, cmd("ip", "addr", "add", "192.168.20.9/24", "dev", "eth0.10"))
	c := copyItemConfig(e.Current)
	c.Addresses[0].Disabled = true
	c.Routes[0].Disabled = true
	if _, err := e.apply(c); err == nil || !strings.Contains(err.Error(), "secondary address") {
		t.Fatalf("wanted secondary address dependency error, got %v", err)
	}
	assertKernelItems(t, true)
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.10")); !strings.Contains(out, "192.168.20.9/24") {
		t.Fatal("rejected change removed secondary address: " + out)
	}
	if e.Pending != nil || e.Current.Addresses[0].Disabled || e.Current.Routes[0].Disabled {
		t.Fatal("rejected change altered saved state or opened an apply transaction")
	}
}

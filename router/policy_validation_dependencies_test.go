package main

import (
	"fmt"
	"strings"
	"testing"
)

func connectedNATVLANFixture() Config {
	c := vrfFixture()
	c.VRFClients = nil
	c.Routes = nil
	c.Addresses[0].CIDR = "10.12.14.1/30"
	c.SourceNATRules = []SourceNATRule{{Name: "AppleCache Server", Sources: []string{"10.12.14.2/32"}, Destinations: []string{"0.0.0.0/0"}, Ingress: "eth0.10", Egress: []string{"eth0.20"}, PublicIP: "203.0.113.9", RoutingVRF: "vrf-ogero", RoutingPriority: 5}}
	return c
}
func TestDisabledClientVLANValidatesSavedConnectedReturnPath(t *testing.T) {
	c := connectedNATVLANFixture()
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	setTestVLAN(&c, "eth0.10", true)
	if err := validate(c); err != nil {
		t.Fatal("VLAN disable rejected", err)
	}
	if !c.VLANs[0].Disabled || c.SourceNATRules[0].Disabled {
		t.Fatal("saved switches mutated")
	}
	if len(activePolicy(c)) != 0 || strings.Contains(sourceNATNFT(c), "AppleCache Server") {
		t.Fatal("disabled ingress still routes or NATs traffic")
	}
	routes, _ := clientObjects(c)
	if len(routes) != 0 {
		t.Fatal("disabled ingress still has active return routes", routes)
	}
	owned, _ := clientOwnedObjects(c)
	if len(owned) != 1 {
		t.Fatal("disabled ingress lost return-route ownership", owned)
	}
	missing := copyVRFConfig(c)
	missing.Addresses = nil
	if err := validate(missing); err != nil || len(activePolicy(missing)) != 0 {
		t.Fatal("missing return path must remain inactive", err)
	}
	disabledAddress := copyVRFConfig(c)
	disabledAddress.Addresses[0].Disabled = true
	if err := validate(disabledAddress); err != nil || len(activePolicy(disabledAddress)) != 0 {
		t.Fatal("disabled address must keep the policy inactive", err)
	}
	wrongVRF := copyVRFConfig(c)
	wrongVRF.SourceNATRules[0].RoutingVRF = "missing"
	if validate(wrongVRF) == nil {
		t.Fatal("disabled VLAN hid unknown VRF")
	}
	setTestVLAN(&c, "eth0.10", false)
	if err := validate(c); err != nil || len(activePolicy(c)) != 1 {
		t.Fatal("re-enable failed", err)
	}
}
func TestKernelConnectedNATVLANDisableEnableAndRollback(t *testing.T) {
	e := kernelEngine(t)
	runner := e.Run
	e.Run = func(c Command) (string, error) {
		if c.File != "" && !strings.HasPrefix(c.File, e.Dir+"/") {
			return "", fmt.Errorf("refusing test write outside temporary state: %s", c.File)
		}
		if len(c.Args) > 0 && (c.Args[0] == "systemctl" || c.Args[0] == "vtysh") {
			return "", fmt.Errorf("refusing host service operation in test: %v", c.Args)
		}
		return runner(c)
	}
	c := connectedNATVLANFixture()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	check := func(active bool) {
		t.Helper()
		route := mustRun(t, cmd("ip", "-j", "-4", "route", "show", "table", "1101", "exact", "10.12.14.2/32"))
		if strings.Contains(route, `"dev":"eth0.10"`) != active {
			t.Fatal("wrong connected return state", route)
		}
		if kernelInterfaceUp(t, "eth0.10") != active {
			t.Fatal("wrong VLAN link state")
		}
		nft := mustRun(t, cmd("nft", "list", "ruleset"))
		if strings.Contains(nft, `comment "AppleCache Server"`) != active {
			t.Fatal("wrong Source NAT state", nft)
		}
	}
	check(true)
	c = copyVRFConfig(e.Current)
	setTestVLAN(&c, "eth0.10", true)
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	check(true)
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	check(false)
	assertReconciled(t, e, e.Current)
	if e.Current.SourceNATRules[0].Disabled {
		t.Fatal("VLAN disable rewrote Source NAT rule intent")
	}
	if err := e.restoreManaged(); err != nil {
		t.Fatal("disabled boot restore", err)
	}
	check(false)
	c = copyVRFConfig(e.Current)
	setTestVLAN(&c, "eth0.10", false)
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	check(true)
	assertReconciled(t, e, e.Current)
	c = copyVRFConfig(e.Current)
	c.SourceNATRules[0].Disabled = true
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	for _, disabled := range []bool{true, false} {
		c = copyVRFConfig(e.Current)
		setTestVLAN(&c, "eth0.10", disabled)
		if _, err := e.apply(c); err != nil {
			t.Fatal(err)
		}
		keepForTest(t, e)
	}
	if !e.Current.SourceNATRules[0].Disabled || len(activePolicy(e.Current)) != 0 {
		t.Fatal("manually disabled rule was resumed")
	}
}

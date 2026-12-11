package main

import (
	"strings"
	"testing"
)

func TestClientReturnRemovalGuidance(t *testing.T) {
	c := vrfFixture()
	c.VRFClients[0].SteeringEnabled = true
	c.Routes = nil
	err := validateVRFClients(c)
	if err == nil {
		t.Fatal("sole return route removal accepted while steering enabled")
	}
	for _, text := range []string{"Routing → Static Routes", "disable", "VRF & client paths", c.VRFClients[0].Name, c.VRFClients[0].Gateway} {
		if !strings.Contains(err.Error(), text) {
			t.Fatal("missing actionable guidance", text, err)
		}
	}
	if !c.VRFClients[0].SteeringEnabled {
		t.Fatal("changed saved intent")
	}
	c.VRFClients[0].SteeringEnabled = false
	if err := validateVRFClients(c); err != nil {
		t.Fatal("prepared inactive path rejected", err)
	}
	state := clientPathStates(c)[c.VRFClients[0].Name]
	if state.Active || !strings.Contains(state.Reason, "return path") {
		t.Fatal(state)
	}
}
func TestClientCoveringReturnAndConnectedSelection(t *testing.T) {
	c := vrfFixture()
	c.Routes[0].Destination = "185.139.12.0/24"
	c.VRFClients[0].Sources = []string{"185.139.12.252/32"}
	c.VRFClients[0].SteeringEnabled = true
	if err := validateVRFClients(c); err != nil {
		t.Fatal("valid covering return blocked", err)
	}
	c.Routes[0].Disabled = true
	if validateVRFClients(c) == nil {
		t.Fatal("disabled covering route accepted")
	}
	c.Routes[0].Disabled = false
	c.Routes[0].Gateway = "10.10.0.3"
	if validateVRFClients(c) == nil {
		t.Fatal("wrong gateway accepted")
	}
	c.Routes = nil
	c.Addresses = append(c.Addresses, Address{Interface: "eth0.10", CIDR: "185.139.12.253/24"})
	if err := validateVRFClients(c); err != nil {
		t.Fatal("connected return blocked", err)
	}
	routes, _ := clientObjects(c)
	found := false
	for _, r := range routes {
		if r.Prefix == "185.139.12.252/32" {
			found = true
			if r.Gateway != "" {
				t.Fatal("connected return generated an unrelated gateway", r)
			}
		}
	}
	if !found {
		t.Fatal("connected return missing")
	}
}
func TestKernelClientReturnRemovalRequiresSafeAlternative(t *testing.T) {
	e := kernelEngine(t)
	c := vrfFixture()
	c.Routes[0].Destination = "185.139.12.252/32"
	c.VRFClients[0].Sources = []string{"185.139.12.252/32"}
	c.VRFClients[0].DefaultGateway = "192.0.2.2"
	c.VRFClients[0].DefaultInterface = "eth0.20"
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	c.VRFClients[0].SteeringEnabled = true
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	beforeRules := mustRun(t, cmd("ip", "-4", "rule", "show"))
	beforeRoutes := mustRun(t, cmd("ip", "-4", "route", "show", "table", "1101"))
	bad := copyVRFConfig(c)
	bad.Routes = nil
	if _, err := e.apply(bad); err == nil || !strings.Contains(err.Error(), "Static Routes") {
		t.Fatal("unsafe deletion not blocked with guidance", err)
	}
	if mustRun(t, cmd("ip", "-4", "rule", "show")) != beforeRules || mustRun(t, cmd("ip", "-4", "route", "show", "table", "1101")) != beforeRoutes {
		t.Fatal("rejected deletion changed forwarding")
	}
	alt := copyVRFConfig(c)
	cover := alt.Routes[0]
	cover.Destination = "185.139.12.0/24"
	alt.Routes = append(alt.Routes, cover)
	if _, err := e.apply(alt); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	alt = copyVRFConfig(e.Current)
	alt.Routes = alt.Routes[1:]
	if _, err := e.apply(alt); err != nil {
		t.Fatal("existing safe alternative not accepted", err)
	}
	if !clientSteeringActive(alt, alt.VRFClients[0]) || mustRun(t, cmd("ip", "-4", "rule", "show")) != beforeRules {
		t.Fatal("safe alternative interrupted steering")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	retired := copyVRFConfig(e.Current)
	retired.VRFClients[0].SteeringEnabled = false
	retired.Routes = nil
	if _, err := e.apply(retired); err != nil {
		t.Fatal("explicitly disabled path cannot retire return", err)
	}
	keepForTest(t, e)
	if state := clientPathStates(e.Current)[retired.VRFClients[0].Name]; state.Active || state.Reason == "" {
		t.Fatal(state)
	}
	if strings.Contains(mustRun(t, cmd("ip", "-4", "rule", "show")), "185.139.12.252") {
		t.Fatal("inactive steering rules remain")
	}
	restored := copyVRFConfig(e.Current)
	restored.Routes = c.Routes
	if _, err := e.apply(restored); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if e.Current.VRFClients[0].SteeringEnabled {
		t.Fatal("restoring return route changed saved enable intent")
	}
}

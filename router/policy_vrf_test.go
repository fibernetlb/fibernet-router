package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func vrfPolicyFixture() Config {
	return Config{VRFs: []VRF{{Name: "vrf-farahnet", Table: 1102}}, Routes: []Route{{Destination: "100.64.0.0/10", Gateway: "10.10.0.2", Interface: "lan0", Metric: 100}}, PolicyRules: []PolicyRule{{Name: "Meta clients", VRF: "vrf-farahnet", Sources: []string{"100.100.60.0/22"}, Ingress: "lan0", Destinations: []string{"157.240.0.0/16"}, Priority: 5}}}
}
func TestVRFDestinationPolicyValidation(t *testing.T) {
	c := vrfPolicyFixture()
	if err := validatePolicy(c); err != nil {
		t.Fatal(err)
	}
	if err := validateVRFs(c); err != nil {
		t.Fatal(err)
	}
	if nft := policyNFT(c); !strings.Contains(nft, "0x4e45044e") || !strings.Contains(nft, "100.100.60.0/22") {
		t.Fatal(nft)
	}
	routes, rules := clientObjects(c)
	if len(routes) != 1 || len(rules) != 0 {
		t.Fatal(routes, rules)
	}
	r := routes["1102/100.100.60.0/22"]
	if r.Gateway != "10.10.0.2" || r.Interface != "lan0" {
		t.Fatal(r)
	}
	c.PolicyRules[0].TableID = 100
	if validatePolicy(c) == nil {
		t.Fatal("accepted simultaneous table and VRF")
	}
	c.PolicyRules[0].TableID = 0
	c.Routes = nil
	if err := validatePolicy(c); err != nil || len(activePolicy(c)) != 0 {
		t.Fatal("missing return path must suspend the saved policy", err)
	}
	c = vrfPolicyFixture()
	c.PolicyRules[0].Sources = []string{"0.0.0.0/0"}
	if validatePolicy(c) == nil {
		t.Fatal("accepted unrestricted sources")
	}
	c = vrfPolicyFixture()
	c.PolicyRules[0].VRF = "missing"
	if validatePolicy(c) == nil {
		t.Fatal("accepted unknown VRF")
	}
	c = vrfPolicyFixture()
	c.PolicyRules[0].Disabled = true
	if len(activePolicy(c)) != 0 {
		t.Fatal("disabled VRF policy is active")
	}
}
func TestVRFPolicySelectorOwnership(t *testing.T) {
	c := vrfPolicyFixture()
	e := &Engine{Run: func(cmd Command) (string, error) { return "[]", nil }}
	steps, err := e.vrfPolicySteps(c)
	if err != nil || len(steps) != 1 {
		t.Fatal(steps, err)
	}
	if !strings.Contains(strings.Join(steps[0].Do.Args, " "), "priority 850 fwmark 0x4e45044e/0xffffffff lookup 1102 protocol 247") {
		t.Fatal(steps)
	}
	e.Current = c
	e.Run = func(cmd Command) (string, error) {
		return `[{"priority":850,"src":"all","fwmark":"0x4e45044e","table":1102,"protocol":"247"}]`, nil
	}
	steps, err = e.vrfPolicySteps(c)
	if err != nil || len(steps) != 0 {
		t.Fatal(steps, err)
	}
	disabled := vrfPolicyFixture()
	disabled.PolicyRules[0].Disabled = true
	steps, err = e.vrfPolicySteps(disabled)
	if err != nil || len(steps) != 1 || steps[0].Do.Args[3] != "del" {
		t.Fatal(steps, err)
	}
	e.Current = Config{}
	if _, err = e.vrfPolicySteps(c); err == nil {
		t.Fatal("adopted unmanaged selector")
	}
}
func TestKernelVRFDestinationPolicy(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("sysctl", "-w", "net.ipv4.ip_forward=1"))
	for _, a := range [][]string{{"ip", "link", "add", "lan0", "type", "dummy"}, {"ip", "link", "set", "lan0", "up"}, {"ip", "addr", "add", "10.10.0.1/30", "dev", "lan0"}, {"ip", "link", "add", "vrf-farahnet", "type", "vrf", "table", "1102"}, {"ip", "link", "set", "vrf-farahnet", "up"}, {"ip", "link", "set", "eth0", "master", "vrf-farahnet"}, {"ip", "addr", "add", "10.190.227.130/30", "dev", "eth0"}, {"ip", "route", "add", "table", "1102", "default", "via", "10.190.227.129", "dev", "eth0"}, {"ip", "route", "add", "table", "1102", "unreachable", "default", "metric", "4278198272"}} {
		mustRun(t, cmd(a...))
	}
	mustRun(t, cmd("ip", "route", "add", "100.64.0.0/10", "via", "10.10.0.2", "dev", "lan0", "metric", "100", "proto", "242"))
	c := vrfPolicyFixture()
	steps, err := e.vrfPolicySteps(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		mustRun(t, s.Do)
	}
	returns, err := e.vrfClientSteps(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range returns {
		mustRun(t, s.Do)
	}
	for _, iface := range []string{"lan0", "eth0"} {
		raw := mustRun(t, cmd("ip", "-j", "-4", "route", "get", "157.240.1.1", "from", "100.100.60.1", "iif", iface, "mark", "0x4e45044e"))
		var rows []map[string]any
		json.Unmarshal([]byte(raw), &rows)
		if len(rows) != 1 || rows[0]["dev"] != "eth0" {
			t.Fatal(raw)
		}
	}
	raw := mustRun(t, cmd("ip", "-j", "-4", "route", "get", "100.100.60.1", "from", "157.240.1.1", "iif", "eth0"))
	if !strings.Contains(raw, "10.10.0.2") {
		t.Fatal(raw)
	}
	mustRun(t, cmd("ip", "route", "del", "table", "1102", "unreachable", "default", "metric", "4278198272"))
	mustRun(t, vrfDefault("add", c.VRFs[0]))
	e.Current = c
	if err := e.restoreManaged(); err != nil {
		t.Fatal("restore existing VRF policy:", err)
	}
	mustRun(t, cmd("ip", "route", "del", "100.64.0.0/10", "via", "10.10.0.2", "dev", "lan0", "metric", "100", "proto", "242"))
	if err := e.restoreManaged(); err != nil {
		t.Fatal("repair missing main return route:", err)
	}
	mustRun(t, cmd("ip", "route", "del", "table", "1102", "default", "via", "10.190.227.129", "dev", "eth0"))
	if _, err := execute(cmd("ip", "-4", "route", "get", "157.240.1.1", "from", "100.100.60.1", "iif", "lan0", "mark", "0x4e45044e")); err == nil {
		t.Fatal("missing VRF default fell through")
	}
	e.Current = c
	disabled := vrfPolicyFixture()
	disabled.PolicyRules[0].Disabled = true
	cleanup, err := e.vrfPolicySteps(disabled)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range cleanup {
		mustRun(t, s.Do)
	}
	cleanup, err = e.vrfClientSteps(disabled)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range cleanup {
		mustRun(t, s.Do)
	}
	raw = mustRun(t, cmd("ip", "-4", "route", "show", "table", "1102"))
	if strings.Contains(raw, "100.100.60.0/22") || !strings.Contains(raw, "unreachable default") {
		t.Fatal(raw)
	}
}

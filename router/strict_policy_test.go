package main

import (
	"strings"
	"testing"
)

func strictPolicyFixture() Config {
	return Config{PreferMainSpecificRoutes: true, VLANs: []VLAN{{Name: "eth0.10", Parent: "eth0", ID: 10}, {Name: "eth0.20", Parent: "eth0", ID: 20}, {Name: "eth0.30", Parent: "eth0", ID: 30}}, Addresses: []Address{{Interface: "eth0.10", CIDR: "10.10.0.1/30"}, {Interface: "eth0.20", CIDR: "192.168.20.5/30"}, {Interface: "eth0.30", CIDR: "192.168.20.9/30"}}, Routes: []Route{{Destination: "100.64.0.0/10", Gateway: "10.10.0.2", Interface: "eth0.10", Metric: 100}, {Destination: "91.240.83.0/26", Gateway: "10.10.0.2", Interface: "eth0.10", Metric: 100}}, PolicyTables: []PolicyTable{{ID: 120, Name: "Upload", Gateway: "192.168.20.6", Interface: "eth0.20", Metric: 100, Force: true}, {ID: 121, Name: "Download", Gateway: "192.168.20.10", Interface: "eth0.30", Metric: 100, Force: true}}, PolicyRules: []PolicyRule{{Name: "Selected upload", TableID: 120, Sources: []string{"100.100.100.0/22"}, Destinations: []string{"91.240.83.0/26"}, Ingress: "eth0.10", Priority: 1}, {Name: "Selected download", TableID: 121, Sources: []string{"91.240.83.0/26"}, Destinations: []string{"100.100.100.0/22"}, Ingress: "eth0.20", Priority: 2}}}
}
func TestStrictPolicyTableMarks(t *testing.T) {
	c := strictPolicyFixture()
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	if policyRuleMark(c, c.PolicyRules[0]) != "0x4e480078" || policyTablePriority(c.PolicyTables[0]) != 815 {
		t.Fatal("strict mark/precedence missing")
	}
	if !strings.Contains(policyNFT(c), "0x4e480079") {
		t.Fatal("reply rule does not use strict mark")
	}
	table := c.PolicyTables[0]
	table.Force = false
	if policyTableMark(table) != policyMark(120) || policyTablePriority(table) != 10120 {
		t.Fatal("ordinary policy behavior changed")
	}
}
func TestKernelStrictPolicySplitPathsAndTransitions(t *testing.T) {
	e := kernelEngine(t)
	c := strictPolicyFixture()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	upload := mustRun(t, cmd("ip", "-4", "route", "get", "91.240.83.1", "from", "100.100.100.7", "iif", "eth0.10", "mark", "0x4e480078"))
	if !strings.Contains(upload, "via 192.168.20.6 dev eth0.20") {
		t.Fatal(upload)
	}
	download := mustRun(t, cmd("ip", "-4", "route", "get", "100.100.100.7", "from", "91.240.83.1", "iif", "eth0.20", "mark", "0x4e480079"))
	if !strings.Contains(download, "via 192.168.20.10 dev eth0.30") {
		t.Fatal(download)
	}
	ordinary := mustRun(t, cmd("ip", "-4", "route", "get", "100.100.100.7", "from", "91.240.83.1", "iif", "eth0.20", "mark", policyMark(121)))
	if !strings.Contains(ordinary, "via 10.10.0.2 dev eth0.10") {
		t.Fatal("unselected route changed", ordinary)
	}
	next := copyVRFConfig(c)
	next.PolicyTables[0].Force = false
	if _, err := e.apply(next); err != nil {
		t.Fatal("strict-to-normal transition", err)
	}
	rules := mustRun(t, cmd("ip", "-4", "rule", "show"))
	if strings.Contains(rules, "fwmark 0x4e480078") {
		t.Fatal("old strict selector retained", rules)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-4", "rule", "show")); !strings.Contains(out, "fwmark 0x4e480078") {
		t.Fatal("rollback lost strict selector")
	}
	next = copyVRFConfig(c)
	next.PolicyTables[0].Disabled = true
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	if len(activePolicy(next)) != 1 {
		t.Fatal("disabled table did not suspend its rule")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	restart := &Engine{Dir: e.Dir, Current: c, Run: execute}
	if err := restart.restoreManaged(); err != nil {
		t.Fatal("strict policy restart", err)
	}
}

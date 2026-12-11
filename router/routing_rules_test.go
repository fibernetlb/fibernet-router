package main

import (
	"strings"
	"testing"
)

func nativeRoutingFixture() Config {
	return Config{Routes: []Route{{Destination: "91.240.83.0/26", Gateway: "10.10.0.2", Interface: "eth0.10", Metric: 100}, {Destination: "8.8.8.8/32", Gateway: "10.10.0.2", Interface: "eth0.10", Metric: 100}}, VLANs: []VLAN{{Name: "eth0.10", Parent: "eth0", ID: 10}, {Name: "eth0.20", Parent: "eth0", ID: 20}, {Name: "eth0.30", Parent: "eth0", ID: 30}}, Addresses: []Address{{Interface: "eth0.10", CIDR: "10.10.0.1/30"}, {Interface: "eth0.20", CIDR: "192.168.20.5/30"}, {Interface: "eth0.30", CIDR: "192.168.20.9/30"}}, PolicyTables: []PolicyTable{{ID: 300, Name: "Unlimited", Gateway: "192.168.20.6", Interface: "auto", Metric: 1, AutoInterface: true}, {ID: 301, Name: "Internet", Gateway: "192.168.20.10", Interface: "auto", Metric: 1, AutoInterface: true}}, RoutingRules: []RoutingRule{{Name: "Specific source", Source: "91.240.83.0/26", Destination: "100.100.0.0/16", TableID: 300, Action: "lookup"}, {Name: "Fallback", Source: "0.0.0.0/0", Destination: "100.100.0.0/16", TableID: 301, Action: "lookup"}}}
}
func TestNativeRoutingDependenciesAndOrder(t *testing.T) {
	c := nativeRoutingFixture()
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	r, state := runtimeRoutingRule(c, c.RoutingRules[0])
	if !state.Active || r.Ingress != "" {
		t.Fatal(r, state)
	}
	tables := routingTableIndex(c)
	if tables[300].Interface != "eth0.20" || tables[300].Disabled {
		t.Fatal(tables)
	}
	c.VLANs[1].Disabled = true
	if _, s := runtimeRoutingRule(c, c.RoutingRules[0]); s.Active {
		t.Fatal("disabled gateway interface left rule active")
	}
	if c.RoutingRules[0].Disabled || c.PolicyTables[0].Disabled {
		t.Fatal("dependency changed enable intent")
	}
	c = nativeRoutingFixture()
	c.RoutingRules[0].IngressVLAN = 210
	if _, s := runtimeRoutingRule(c, c.RoutingRules[0]); s.Active {
		t.Fatal("missing ingress VLAN active")
	}
	c.RoutingRules[0].IngressVLAN = 10
	if r, s := runtimeRoutingRule(c, c.RoutingRules[0]); !s.Active || r.Ingress != "eth0.10" {
		t.Fatal(r, s)
	}
	c.RoutingRules[0].RoutingMark = "SpeedTest"
	if _, s := runtimeRoutingRule(c, c.RoutingRules[0]); s.Active {
		t.Fatal("untranslated RouterOS mark active")
	}
	c = nativeRoutingFixture()
	c.PolicyTables = c.PolicyTables[1:]
	if err := validate(c); err != nil {
		t.Fatal("missing table must keep rule inactive", err)
	}
	if _, s := runtimeRoutingRule(c, c.RoutingRules[0]); s.Active {
		t.Fatal("deleted table active")
	}
}
func TestKernelNativeOrderedLookupsAndFallback(t *testing.T) {
	e := kernelEngine(t)
	c := nativeRoutingFixture()
	c.RoutingRules[0].IngressVLAN = 10
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	lookup := func(source string) string {
		return mustRun(t, cmd("ip", "-4", "route", "get", "100.100.100.7", "from", source, "iif", "eth0.10"))
	}
	if out := lookup("91.240.83.1"); !strings.Contains(out, "via 192.168.20.6 dev eth0.20") {
		t.Fatal(out)
	}
	if out := lookup("8.8.8.8"); !strings.Contains(out, "via 192.168.20.10 dev eth0.30") {
		t.Fatal(out)
	}
	if _, err := e.plan(c); err != nil {
		t.Log(mustRun(t, cmd("ip", "-j", "-4", "rule", "show")))
		t.Fatal("native rule ownership/idempotence", err)
	}
	next := copyVRFConfig(c)
	next.PolicyTables[0].Disabled = true
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	if out := lookup("91.240.83.1"); !strings.Contains(out, "via 192.168.20.10 dev eth0.30") {
		t.Fatal("lookup did not fall through inactive table", out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := lookup("91.240.83.1"); !strings.Contains(out, "via 192.168.20.6 dev eth0.20") {
		t.Fatal("rollback lost original lookup", out)
	}
	next = copyVRFConfig(c)
	next.RoutingRules[0].Disabled = true
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	restart := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restart.restoreManaged(); err != nil {
		t.Fatal("restore failed", err)
	}
	if out := lookup("91.240.83.1"); !strings.Contains(out, "via 192.168.20.10 dev eth0.30") {
		t.Fatal(out)
	}
}

func TestKernelNativeLookupBeforeProviderVRF(t *testing.T) {
	e := kernelEngine(t)
	c := nativeRoutingFixture()
	c.VRFs = []VRF{{Name: "provider", Table: 1101}}
	c.VLANs = append(c.VLANs, VLAN{Name: "eth0.40", Parent: "eth0", ID: 40, VRF: "provider"})
	c.Addresses = append(c.Addresses, Address{Interface: "eth0.40", CIDR: "198.51.100.1/30"})
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	mustRun(t, cmd("ip", "-4", "route", "add", "default", "via", "198.51.100.2", "dev", "eth0.40", "table", "1101", "proto", "99"))
	out := mustRun(t, cmd("ip", "-4", "route", "get", "100.100.100.7", "from", "91.240.83.1", "iif", "eth0.40"))
	if !strings.Contains(out, "via 192.168.20.6 dev eth0.20") {
		t.Fatal("provider VRF swallowed imported lookup", out)
	}
}

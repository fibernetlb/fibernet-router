package main

import (
	"strings"
	"testing"
)

func TestMainDNATReplyRuleValidationAndOwnership(t *testing.T) {
	c := nativeRoutingFixture()
	r := c.RoutingRules[0]
	r.MainDNATReply = true
	c.RoutingRules[0] = r
	if err := validateRoutingRules(c); err != nil {
		t.Fatal(err)
	}
	command, ok := nativeRoutingCommand(c, r, 0, "add")
	if !ok {
		t.Fatal("inactive")
	}
	if !strings.Contains(strings.Join(command.Args, " "), "fwmark 0x4e4600fe/0xffffffff") {
		t.Fatal(command)
	}
	row := map[string]any{"priority": 100, "table": 300, "protocol": 250, "src": "91.240.83.0/26", "dst": "100.100.0.0/16", "fwmark": "0x4e4600fe"}
	if !nativeRoutingMatches(row, command) {
		t.Fatal("exact DNAT selector is not owned")
	}
	row["fwmark"] = "0x4e46044d"
	if nativeRoutingMatches(row, command) {
		t.Fatal("claimed provider reply mark")
	}
	row["fwmark"] = "0x4e4600fe"
	row["fwmask"] = "0xffff0000"
	if nativeRoutingMatches(row, command) {
		t.Fatal("claimed broad mark mask")
	}
	c.RoutingRules[0].Destination = "0.0.0.0/0"
	if validateRoutingRules(c) == nil {
		t.Fatal("unrestricted reply rule accepted")
	}
	c.RoutingRules[0] = r
	c.RoutingRules[0].RoutingMark = "old RouterOS"
	if validateRoutingRules(c) == nil {
		t.Fatal("incompatible symbolic mark accepted")
	}
}

func TestKernelMainDNATRepliesKeepCDNReturnPath(t *testing.T) {
	e := kernelEngine(t)
	c := nativeRoutingFixture()
	special := RoutingRule{Name: "Akamai DNAT replies", Source: "91.240.83.0/26", Destination: "100.64.0.0/10", TableID: 300, Action: "lookup", MainDNATReply: true}
	c.RoutingRules = append([]RoutingRule{special}, c.RoutingRules...)
	c.DestinationNATRules = []DestinationNATRule{{Name: "Akamai redirect", AnyIngress: true, Destinations: []string{"80.83.19.0/24"}, ToAddress: "91.240.83.1"}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	lookup := func(mark string) string {
		return mustRun(t, cmd("ip", "-4", "route", "get", "100.100.65.137", "from", "91.240.83.1", "iif", "eth0.10", "mark", mark))
	}
	for _, mark := range []string{"0", "0x4e4600fe"} {
		if out := lookup(mark); !strings.Contains(out, "via 192.168.20.6 dev eth0.20") {
			t.Fatal(mark, out)
		}
	}
	mustRun(t, cmd("ip", "-4", "rule", "add", "priority", "830", "fwmark", "0x4e46044d/0xffffffff", "lookup", "301", "protocol", "99"))
	if out := lookup("0x4e46044d"); !strings.Contains(out, "via 192.168.20.10 dev eth0.30") {
		t.Fatal("provider context overridden", out)
	}
	mustRun(t, cmd("ip", "-4", "rule", "del", "priority", "830", "fwmark", "0x4e46044d/0xffffffff", "lookup", "301", "protocol", "99"))
	if _, err := e.plan(c); err != nil {
		t.Fatal("non-idempotent DNAT rule", err)
	}
	next := copyVRFConfig(c)
	next.RoutingRules[0].TableID = 301
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	if out := lookup("0x4e4600fe"); !strings.Contains(out, "via 192.168.20.10 dev eth0.30") {
		t.Fatal(out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := lookup("0x4e4600fe"); !strings.Contains(out, "via 192.168.20.6 dev eth0.20") {
		t.Fatal("rollback", out)
	}
	restart := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restart.restoreManaged(); err != nil {
		t.Fatal("boot restore", err)
	}
	if out := lookup("0x4e4600fe"); !strings.Contains(out, "via 192.168.20.6 dev eth0.20") {
		t.Fatal("restore lost DNAT path", out)
	}
}

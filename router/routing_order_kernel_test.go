package main

import (
	"strings"
	"testing"
)

func TestKernelRoutingRowOrderControlsFirstMatch(t *testing.T) {
	e := kernelEngine(t)
	c := nativeRoutingFixture()
	specific, broad := c.RoutingRules[0], c.RoutingRules[1]
	specialDNAT, broadDNAT := specific, broad
	specialDNAT.Name = "Specific DNAT"
	specialDNAT.MainDNATReply = true
	broadDNAT.Name = "Fallback DNAT"
	broadDNAT.MainDNATReply = true
	c.RoutingRules = []RoutingRule{specific, specialDNAT, broad, broadDNAT}
	c.DestinationNATRules = []DestinationNATRule{{Name: "CDN redirect", AnyIngress: true, Destinations: []string{"80.83.19.0/24"}, ToAddress: "91.240.83.1"}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	lookup := func(mark string) string {
		return mustRun(t, cmd("ip", "-4", "route", "get", "100.100.100.7", "from", "91.240.83.1", "iif", "eth0.10", "mark", mark))
	}
	for _, mark := range []string{"0", "0x4e4600fe"} {
		if out := lookup(mark); !strings.Contains(out, "via 192.168.20.6 dev eth0.20") {
			t.Fatal("first specific rule", mark, out)
		}
	}
	next := copyVRFConfig(c)
	next.RoutingRules = []RoutingRule{c.RoutingRules[2], c.RoutingRules[3], c.RoutingRules[0], c.RoutingRules[1]}
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	for _, mark := range []string{"0", "0x4e4600fe"} {
		if out := lookup(mark); !strings.Contains(out, "via 192.168.20.10 dev eth0.30") {
			t.Fatal("first moved rule did not win", mark, out)
		}
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	for _, mark := range []string{"0", "0x4e4600fe"} {
		if out := lookup(mark); !strings.Contains(out, "via 192.168.20.6 dev eth0.20") {
			t.Fatal("rollback did not restore order", mark, out)
		}
	}
}

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func defaultRouteTestEngine() *Engine {
	return &Engine{Run: func(c Command) (string, error) {
		args := strings.Join(c.Args, " ")
		if strings.Contains(args, "addr show") {
			return `[{"addr_info":[{"local":"192.0.2.1","prefixlen":24}]}]`, nil
		}
		if strings.Contains(args, "route show") {
			return `[{"dst":"default","gateway":"192.0.2.254","dev":"eth0","protocol":"static","flags":[]}]`, nil
		}
		return "", fmt.Errorf("unexpected command: %s", args)
	}}
}
func defaultRouteConfig(metric int) Config {
	return Config{RouterDefaultRoute: &RouterDefaultRoute{Gateway: "192.0.2.253", Interface: "eth0", Metric: metric}}
}
func TestRouterDefaultValidationAndUndo(t *testing.T) {
	e := defaultRouteTestEngine()
	steps, err := e.routerDefaultSteps(defaultRouteConfig(0))
	if err != nil || len(steps) != 1 {
		t.Fatal(steps, err)
	}
	do := strings.Join(steps[0].Do.Args, " ")
	undo := strings.Join(steps[0].Undo.Args, " ")
	if !strings.Contains(do, "replace table main default via 192.0.2.253") || !strings.Contains(undo, "via 192.0.2.254") || !strings.Contains(undo, "proto static") {
		t.Fatal("wrong main route/undo", steps)
	}
	steps, err = e.routerDefaultSteps(defaultRouteConfig(100))
	if err != nil || len(steps) != 2 || steps[0].Do.Args[3] != "add" || steps[1].Do.Args[3] != "del" {
		t.Fatal("metric change did not add replacement before removal", steps, err)
	}
	for _, gateway := range []string{"192.0.2.1", "192.0.2.0", "192.0.2.255", "198.51.100.1", "127.0.0.1"} {
		c := defaultRouteConfig(0)
		c.RouterDefaultRoute.Gateway = gateway
		if _, err = e.routerDefaultSteps(c); err == nil {
			t.Fatal("unsafe gateway accepted", gateway)
		}
	}
	c := defaultRouteConfig(0)
	c.Interfaces = []InterfaceState{{Name: "eth0", Disabled: true}}
	if validateRouterDefault(c) == nil {
		t.Fatal("disabled egress accepted")
	}
	c = defaultRouteConfig(0)
	c.Interfaces = []InterfaceState{{Name: "eth0", VRF: "blue"}}
	if validateRouterDefault(c) == nil {
		t.Fatal("VRF egress accepted for main")
	}
}
func TestRouterDefaultUnmanagedDefaultsAndNoOptIn(t *testing.T) {
	e := &Engine{Run: func(Command) (string, error) { t.Fatal("read/wrote kernel without opting in"); return "", nil }}
	if steps, err := e.routerDefaultSteps(Config{}); err != nil || len(steps) != 0 {
		t.Fatal(steps, err)
	}
	for _, raw := range []string{`[{"gateway":"192.0.2.254","dev":"eth0","protocol":"dhcp"}]`, `[{"gateway":"192.0.2.254","dev":"eth0","protocol":"bgp"}]`, `[{},{}]`, `[{"gateway":"192.0.2.254","dev":"eth0","protocol":"static","nhid":10}]`} {
		if _, err := parseRouterDefault(raw); err == nil {
			t.Fatal("foreign/ambiguous default accepted", raw)
		}
	}
	e.Current = defaultRouteConfig(0)
	if _, err := e.routerDefaultSteps(Config{}); err == nil {
		t.Fatal("managed main default removal accepted")
	}
	b, _ := json.Marshal(Config{})
	if strings.Contains(string(b), "routerDefaultRoute") {
		t.Fatal("existing configs changed")
	}
}
func TestKernelRouterDefaultApplyRollbackAndBootRestore(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "addr", "add", "192.0.2.1/24", "dev", "eth0"))
	mustRun(t, cmd("ip", "-4", "route", "add", "default", "via", "192.0.2.254", "dev", "eth0", "proto", "static"))
	check := func(gateway string, metric int, protocol string) {
		t.Helper()
		out := mustRun(t, cmd("ip", "-j", "-4", "route", "show", "table", "main", "exact", "0.0.0.0/0"))
		r, err := parseRouterDefault(out)
		if err != nil || r == nil || r.Gateway != gateway || r.Metric != metric || fmt.Sprint(r.Protocol) != protocol {
			t.Fatal(out, err)
		}
	}
	for _, metric := range []int{0, 100} {
		c := defaultRouteConfig(metric)
		if _, err := e.apply(c); err != nil {
			t.Fatal(err)
		}
		if e.Pending == nil || time.Until(e.Pending.Deadline) < 110*time.Second {
			t.Fatal("rollback window missing")
		}
		check("192.0.2.253", metric, "242")
		if err := e.rollbackLocked(); err != nil {
			t.Fatal(err)
		}
		check("192.0.2.254", 0, "static")
	}
	runner := e.Run
	failed := false
	e.Run = func(c Command) (string, error) {
		if !failed && strings.Contains(strings.Join(c.Args, " "), "route del table main default via 192.0.2.254") {
			failed = true
			return "", fmt.Errorf("injected route failure")
		}
		return runner(c)
	}
	if _, err := e.apply(defaultRouteConfig(100)); err == nil || !failed {
		t.Fatal("failure not exercised")
	}
	check("192.0.2.254", 0, "static")
	e.Run = runner
	c := defaultRouteConfig(0)
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if err := e.save("config.json", c); err != nil {
		t.Fatal(err)
	}
	e.Current = c
	e.Pending = nil
	os.Remove(filepath.Join(e.Dir, "pending.json"))
	mustRun(t, cmd("ip", "-4", "route", "replace", "default", "via", "192.0.2.254", "dev", "eth0", "proto", "static"))
	if err := e.restoreManaged(); err != nil {
		t.Fatal("boot restore", err)
	}
	check("192.0.2.253", 0, "242")
	t.Log("default replaced, metric migration rolled back, partial failure restored original, saved gateway restored after OS default returned")
}

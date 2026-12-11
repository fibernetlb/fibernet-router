package main

import (
	"strings"
	"testing"
)

func TestManagementUsesConfiguredGateway(t *testing.T) {
	c := Config{ManagementAddress: &Address{Interface: "eth0", CIDR: "111.1.1.254/24"}, RouterDefaultRoute: &RouterDefaultRoute{Interface: "eth0", Gateway: "111.1.1.1"}}
	if err := validateManagementAddress(c); err != nil {
		t.Fatal("former gateway cannot be reused", err)
	}
	c.RouterDefaultRoute.Gateway = "111.1.1.254"
	if err := validateManagementAddress(c); err == nil || !strings.Contains(err.Error(), "upstream gateway") {
		t.Fatal("configured gateway was not protected", err)
	}
	c.ManagementAddress.CIDR = "111.1.1.1/24"
	c.RouterDefaultRoute.Gateway = "111.1.1.1"
	if validateManagementAddress(c) == nil {
		t.Fatal("new upstream gateway could be claimed")
	}
}
func TestKernelManagementFormerGatewayRollback(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "link", "set", "eth0", "name", "enp130s0f1"))
	mustRun(t, cmd("ip", "addr", "add", "111.1.1.30/24", "dev", "enp130s0f1"))
	mustRun(t, cmd("ip", "addr", "add", "192.168.53.254/24", "dev", "enp130s0f1"))
	mustRun(t, cmd("ip", "route", "add", "default", "via", "111.1.1.1", "dev", "enp130s0f1", "proto", "static"))
	next := Config{ManagementAddress: &Address{Interface: "enp130s0f1", CIDR: "111.1.1.254/24"}}
	if _, err := e.apply(next); err != nil {
		t.Fatal("live gateway discovery rejected available former gateway", err)
	}
	out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "enp130s0f1"))
	if !strings.Contains(out, "111.1.1.254/24") || strings.Contains(out, "111.1.1.30/24") || !strings.Contains(out, "192.168.53.254/24") {
		t.Fatal(out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	out = mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "enp130s0f1"))
	if !strings.Contains(out, "111.1.1.30/24") || strings.Contains(out, "111.1.1.254/24") {
		t.Fatal("rollback failed", out)
	}
	// When the default really does point to .254, runtime planning still rejects it.
	mustRun(t, cmd("ip", "route", "replace", "default", "via", "111.1.1.254", "dev", "enp130s0f1", "proto", "static"))
	if _, err := e.plan(next); err == nil {
		t.Fatal("live upstream gateway was accepted as management")
	}
}

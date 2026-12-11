package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagementAddressValidationAndHostConfirmation(t *testing.T) {
	e := &Engine{Run: func(Command) (string, error) {
		t.Fatal("management disabled must not inspect or modify networking")
		return "", nil
	}}
	if steps, err := e.managementAddressSteps(Config{}); err != nil || len(steps) != 0 {
		t.Fatal(steps, err)
	}
	for _, cidr := range []string{"127.0.0.1/8", "111.1.1.0/24", "111.1.1.255/24", "0.0.0.0/0", "::1/128"} {
		if validateManagementAddress(Config{ManagementAddress: &Address{Interface: "eth0", CIDR: cidr}}) == nil {
			t.Fatal("unsafe management address", cidr)
		}
	}
	next := Config{ManagementAddress: &Address{Interface: "eth0", CIDR: "192.0.2.10/24"}}
	if err := validateManagementAddress(next); err != nil {
		t.Fatal(err)
	}
	e = &Engine{Dir: t.TempDir(), Pending: &Journal{Previous: Config{}, Proposed: next, Deadline: time.Now().Add(time.Minute)}}
	if err := e.save("pending.json", e.Pending); err != nil {
		t.Fatal(err)
	}
	s := &Server{Engine: e, session: "test"}
	if !s.managementHostAllowed("192.0.2.10") || s.managementHostAllowed("evil.example") {
		t.Fatal("host binding")
	}
	request := httptest.NewRequest("POST", "https://111.1.1.30:9443/api/confirm", nil)
	request.TLS = &tls.ConnectionState{}
	request.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "test"})
	s.PublicHosts = map[string]bool{"111.1.1.30": true}
	w := httptest.NewRecorder()
	s.handler(w, request)
	if w.Code != 409 || e.Pending == nil {
		t.Fatal("old host confirmed replacement", w.Code)
	}
	request = httptest.NewRequest("POST", "https://192.0.2.10:9443/api/confirm", nil)
	request.TLS = &tls.ConnectionState{}
	request.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "test"})
	w = httptest.NewRecorder()
	s.handler(w, request)
	if w.Code != 200 || e.Pending != nil || e.Current.ManagementAddress == nil {
		t.Fatal("new management address could not confirm", w.Code, w.Body.String())
	}
}
func TestKernelManagementReplacementRollbackAndBootRestore(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "link", "set", "eth0", "name", "enp130s0f1"))
	mustRun(t, cmd("ip", "addr", "add", "111.1.1.30/24", "dev", "enp130s0f1"))
	mustRun(t, cmd("ip", "addr", "add", "111.1.1.32/24", "dev", "enp130s0f1"))
	mustRun(t, cmd("ip", "route", "add", "default", "via", "111.1.1.254", "dev", "enp130s0f1", "proto", "static"))
	next := Config{ManagementAddress: &Address{Interface: "enp130s0f1", CIDR: "111.1.1.31/24"}}
	check := func(want, absent string) {
		t.Helper()
		out := mustRun(t, cmd("ip", "-j", "-4", "addr", "show", "dev", "enp130s0f1"))
		if !strings.Contains(out, `"local":"`+want+`"`) || !strings.Contains(out, `"local":"111.1.1.32"`) || strings.Contains(out, `"local":"`+absent+`"`) {
			t.Fatal(out)
		}
		if strings.TrimSpace(mustRun(t, cmd("sysctl", "-n", "net.ipv4.conf.enp130s0f1.promote_secondaries"))) != "0" {
			t.Fatal("temporary promotion setting left changed")
		}
	}
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	check("111.1.1.31", "111.1.1.30")
	if e.Pending == nil || time.Until(e.Pending.Deadline) < 110*time.Second {
		t.Fatal("rollback window missing")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	check("111.1.1.30", "111.1.1.31")
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf.enp130s0f1.promote_secondaries=1"))
	mustRun(t, cmd("ip", "addr", "add", "111.1.1.30/24", "dev", "enp130s0f1"))
	mustRun(t, cmd("ip", "addr", "del", "111.1.1.31/24", "dev", "enp130s0f1"))
	mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf.enp130s0f1.promote_secondaries=0"))
	raw, err := os.ReadFile(filepath.Join(e.Dir, "pending.json"))
	if err != nil {
		t.Fatal(err)
	}
	rebooted := &Engine{Dir: e.Dir, Run: e.Run, Pending: &Journal{}}
	if err = json.Unmarshal(raw, rebooted.Pending); err != nil {
		t.Fatal(err)
	}
	if err = rebooted.rollbackLocked(); err != nil {
		t.Fatal("pending rollback after OS address restoration", err)
	}
	e = rebooted
	check("111.1.1.30", "111.1.1.31")
	runner := e.Run
	failed := false
	e.Run = func(c Command) (string, error) {
		if !failed && strings.Contains(strings.Join(c.Args, " "), "promote_secondaries=0") {
			failed = true
			return "", fmt.Errorf("injected final setting failure")
		}
		return runner(c)
	}
	if _, err := e.apply(next); err == nil || !failed {
		t.Fatal("partial failure not tested")
	}
	e.Run = runner
	check("111.1.1.30", "111.1.1.31")
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	// Simulate OS restoring its Netplan address after a boot/reconfigure.
	mustRun(t, cmd("ip", "addr", "add", "111.1.1.30/24", "dev", "enp130s0f1"))
	if err := e.restoreManaged(); err != nil {
		t.Fatal("boot override", err)
	}
	check("111.1.1.31", "111.1.1.30")
	// A second replacement on another subnet can change the default in one journal.
	changed := next
	changed.ManagementAddress = &Address{Interface: "enp130s0f1", CIDR: "192.0.2.10/24"}
	changed.RouterDefaultRoute = &RouterDefaultRoute{Interface: "enp130s0f1", Gateway: "192.0.2.254"}
	if _, err := e.apply(changed); err != nil {
		t.Fatal("subnet and gateway migration", err)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	check("111.1.1.31", "192.0.2.10")
	if _, err := os.Stat(filepath.Join(e.Dir, "pending.json")); !os.IsNotExist(err) {
		t.Fatal("rollback journal retained", err)
	}
	t.Log("management replaced, secondary retained, rollback restored, partial failure recovered, boot override reapplied, subnet+default migration rolled back")
}

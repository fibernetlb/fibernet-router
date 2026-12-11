package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSmartProfilePriorityOrderingAndValidation(t *testing.T) {
	p := smartFixture()
	p.Rules[0].Priority = 5
	p.Rules[1].Priority = 0
	text := smartNFT(p, "", false)
	if strings.Index(text, `comment "ICMP"`) > strings.Index(text, `comment "Priority subnet"`) {
		t.Fatal("higher-priority match not evaluated first", text)
	}
	if !strings.Contains(text, "0x78010006") || !strings.Contains(text, "0x78010008") {
		t.Fatal("wrong queue bands", text)
	}
	for _, priority := range []int{-1, 8} {
		p.Rules[0].Priority = priority
		if validateSmartQoS(p) == nil {
			t.Fatal("invalid priority accepted")
		}
	}
	p = smartFixture()
	q := p
	q.ProfileID = 1
	q.Name = "Second"
	if smartProfileClass(p) == smartProfileClass(q) || smartProfileMajor(p) == smartProfileMajor(q) || smartProfilePref(p) == smartProfilePref(q) {
		t.Fatal("profile queue identifiers collide")
	}
	p.WireOSReturns = []string{"wire0"}
	q.WireOSReturns = []string{"wire0"}
	q.Client = "lan1"
	text = smartMultiNFT([]SmartQoSConfig{p, q}, map[string]string{}, false)
	if strings.Count(text, `iifname "wan0" meta nfproto ipv4 meta mark`) != 2 || strings.Contains(text, "@wireos_profiles meta priority 0x00000002") {
		t.Fatal("same provider must share one WireOS provider identity", text)
	}
}
func TestSmartProfileCreateDisabledAndRevisionGuards(t *testing.T) {
	dir := t.TempDir()
	s := &Server{Engine: &Engine{Dir: dir}, session: "test"}
	call := func(body string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://localhost/api/qos/smart/profiles", strings.NewReader(body))
		if auth {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "test"})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		return w
	}
	p := smartFixture()
	p.Name = "NOVA"
	revision := settingsRevision([]byte("[]"))
	raw, _ := json.Marshal(map[string]any{"revision": revision, "action": "add", "config": p})
	if w := call(string(raw), false); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := call(string(raw), true)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	rows, _, err := s.loadExtraSmartProfiles()
	if err != nil || len(rows) != 1 || rows[0].Enabled || rows[0].ProfileID != 1 {
		t.Fatal("new profile not isolated/disabled", rows, err)
	}
	info, _ := os.Stat(filepath.Join(dir, "qos-smart-profiles.json"))
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	if w := call(string(raw), true); w.Code != 409 {
		t.Fatal("stale revision accepted", w.Code)
	}
	loaded, _, err := s.loadSmartProfile(1)
	if err != nil || loaded.Name != "NOVA" {
		t.Fatal(loaded, err)
	}
}
func TestKernelSmartProfileIsolationDisableAndRollback(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "link", "set", "eth0", "name", "lan0"))
	for _, name := range []string{"wan0", "wan1", "wan2", "wire0"} {
		mustRun(t, cmd("ip", "link", "add", name, "type", "dummy"))
		mustRun(t, cmd("ip", "link", "set", name, "up"))
	}
	s := &Server{Engine: e}
	p := smartFixture()
	p.WireOSReturns = []string{"wire0"}
	p.Rules[0].Priority = 5
	off := p
	off.Enabled = false
	if err := s.configureSmartQoS(p, off); err != nil {
		t.Fatal(err)
	}
	if err := s.saveSmartProfile(p); err != nil {
		t.Fatal(err)
	}
	q := p
	q.ProfileID = 1
	q.Name = "Second"
	q.Provider = "wan1"
	q.PurchasedMbps = 10
	q.ShaperMbps = 10
	offQ := q
	offQ.Enabled = false
	if err := saveTelemetryJSON(filepath.Join(e.Dir, "qos-smart-profiles.json"), []SmartQoSConfig{offQ}); err != nil {
		t.Fatal(err)
	}
	if err := s.configureSmartQoS(q, offQ); err != nil {
		t.Fatal("second profile", err)
	}
	if err := s.saveSmartProfile(q); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []SmartQoSConfig{p, q} {
		counters, err := readSmartNFTCounters(context.Background(), profile)
		if err != nil || len(counters) != 3 {
			t.Fatal("profile counter mapping", profile.ProfileID, counters, err)
		}
	}
	if err := s.configureSmartQoS(off, p); err != nil {
		t.Fatal("disable first", err)
	}
	if err := s.saveSmartProfile(off); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		classes := mustRun(t, cmd("tc", "class", "show", "dev", "lan0", "parent", qosHandle))
		if strings.Contains(classes, "class htb "+smartProfileClass(p)+" ") || !strings.Contains(classes, "class htb "+smartProfileClass(q)+" ") {
			t.Fatal("one profile disturbed another", classes)
		}
		if root, err := s.qosRoot("lan0"); err != nil || root != "owned" {
			t.Fatal("shared root lost", root, err)
		}
	}
	check()
	third := q
	third.ProfileID = 2
	third.Name = "Third"
	third.Provider = "wan2"
	offThird := third
	offThird.Enabled = false
	saveTelemetryJSON(filepath.Join(e.Dir, "qos-smart-profiles.json"), []SmartQoSConfig{q, offThird})
	runner := e.Run
	failed := false
	e.Run = func(c Command) (string, error) {
		if !failed && strings.Contains(strings.Join(c.Args, " "), "pref 58006 handle 2 basic") {
			failed = true
			return "", fmt.Errorf("injected new profile filter failure")
		}
		return runner(c)
	}
	if err := s.configureSmartQoS(third, offThird); err == nil || !failed {
		t.Fatal("partial failure not exercised")
	}
	e.Run = runner
	check()
	classes := mustRun(t, cmd("tc", "class", "show", "dev", "lan0", "parent", qosHandle))
	if strings.Contains(classes, "class htb "+smartProfileClass(third)+" ") {
		t.Fatal("failed profile left queue", classes)
	}
	s.restoreSmartQoS()
	check()
	if s.SmartQoSError != "" {
		t.Fatal(s.SmartQoSError)
	}
	if _, err := readSmartNFTCounters(context.Background(), q); err != nil {
		t.Fatal("remaining profile lost classifier", err)
	}
	t.Log("independent profile classes and counters; disabling one and failing another preserved active profile and shared root; boot restore succeeded")
}

func TestSmartDisabledProfileDoesNotTouchKernel(t *testing.T) {
	s := &Server{Engine: &Engine{Dir: t.TempDir(), Run: func(c Command) (string, error) { t.Fatalf("disabled profile ran %v", c.Args); return "", nil }}}
	p := smartFixture()
	p.Enabled = false
	if err := s.configureSmartQoS(p, p); err != nil {
		t.Fatal(err)
	}
}

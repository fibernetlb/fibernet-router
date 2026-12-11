package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBGPPeerNamesDoNotChangeRoutingOrAuthentication(t *testing.T) {
	old := advancedBGPFixture()
	next := publicConfig(old)
	next.BGP.Neighbors[0].Name = "Netflix upstream"
	resolved, err := resolveBGPSecrets(next, old)
	if err != nil || resolved.BGP.Neighbors[0].Password != syntheticBGPSecret {
		t.Fatal("rename changed peer password", err)
	}
	if err := validate(resolved); err != nil {
		t.Fatal(err)
	}
	if frrRules(resolved.BGP) != frrRules(old.BGP) {
		t.Fatal("display name changed rendered routing")
	}
	for _, name := range []string{" leading", "trailing ", "bad\nname", strings.Repeat("x", 65)} {
		c := advancedBGPFixture()
		c.BGP.Neighbors[0].Name = name
		if validate(c) == nil {
			t.Fatal("invalid peer name accepted")
		}
	}
}

func TestBGPPasswordRevealExplicitAuthenticatedOnly(t *testing.T) {
	s := &Server{Engine: &Engine{Current: advancedBGPFixture()}, session: "fixture"}
	call := func(method string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://localhost:9080/api/bgp/passwords", strings.NewReader("{}"))
		if auth {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "fixture"})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		return w
	}
	if r := call("POST", false); r.Code != 401 || strings.Contains(r.Body.String(), syntheticBGPSecret) {
		t.Fatal("unauthenticated secret access")
	}
	if r := call("GET", true); r.Code != 405 || strings.Contains(r.Body.String(), syntheticBGPSecret) {
		t.Fatal("secret exposed to implicit GET")
	}
	r := call("POST", true)
	if r.Code != 200 || !strings.Contains(r.Body.String(), syntheticBGPSecret) || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("explicit reveal failed")
	}
	if b, _ := json.Marshal(publicConfig(s.Engine.Current)); strings.Contains(string(b), syntheticBGPSecret) {
		t.Fatal("normal config now exposes secrets")
	}
}

func TestInstalledBGPRoutesBounded(t *testing.T) {
	rows, more, err := readInstalledBGPRoutes(strings.NewReader(`[{"dst":"77.75.92.2","gateway":"10.190.255.17","dev":"vlan1"},{"dst":"default"},{"dst":"192.0.2.0/24"}]`), 2)
	if err != nil || !more || len(rows) != 2 || rows[0]["dst"] != "77.75.92.2/32" || rows[1]["dst"] != "0.0.0.0/0" {
		t.Fatal("bounded route read failed", rows, more, err)
	}
	rows, more, err = readInstalledBGPRoutes(strings.NewReader(`[]`), 200)
	if err != nil || more || len(rows) != 0 {
		t.Fatal("empty route table failed")
	}
	if _, _, err = readInstalledBGPRoutes(strings.NewReader(`not json`), 200); err == nil {
		t.Fatal("invalid route output accepted")
	}
	for _, vrf := range []string{"all", "blue;reload", "blue\nexit"} {
		if _, err := bgpContext(vrf); err == nil {
			t.Fatal("unsafe VRF accepted")
		}
	}
}

func TestKernelBGPInstalledRoutesByVRF(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "address", "add", "192.0.2.1/24", "dev", "eth0"))
	mustRun(t, cmd("ip", "route", "add", "203.0.113.0/24", "via", "192.0.2.2", "dev", "eth0", "proto", "186"))
	mustRun(t, cmd("ip", "route", "add", "203.0.114.0/24", "via", "192.0.2.2", "dev", "eth0", "proto", "static"))
	mustRun(t, cmd("ip", "link", "add", "blue", "type", "vrf", "table", "1001"))
	mustRun(t, cmd("ip", "link", "set", "blue", "up"))
	mustRun(t, cmd("ip", "link", "add", "blue0", "type", "dummy"))
	mustRun(t, cmd("ip", "link", "set", "blue0", "master", "blue"))
	mustRun(t, cmd("ip", "link", "set", "blue0", "up"))
	mustRun(t, cmd("ip", "address", "add", "198.51.100.1/24", "dev", "blue0"))
	mustRun(t, cmd("ip", "route", "add", "10.10.0.0/16", "via", "198.51.100.2", "dev", "blue0", "table", "1001", "proto", "186"))
	s := &Server{Engine: e, session: "fixture"}
	call := func(query string) map[string]any {
		r := httptest.NewRequest("GET", "http://localhost:9080/api/bgp/routes?"+query, nil)
		r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "fixture"})
		w := httptest.NewRecorder()
		s.handler(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	main := call("vrf=default")
	routes := main["routes"].([]any)
	if len(routes) != 1 || routes[0].(map[string]any)["dst"] != "203.0.113.0/24" {
		t.Fatal("non-BGP or VRF routes leaked into main result")
	}
	blue := call("vrf=blue")
	routes = blue["routes"].([]any)
	if len(routes) != 1 || routes[0].(map[string]any)["dst"] != "10.10.0.0/16" {
		t.Fatal("VRF route isolation failed")
	}
	filtered := call("vrf=default&prefix=10.0.0.0/8")
	if len(filtered["routes"].([]any)) != 0 {
		t.Fatal("subnet filter ignored")
	}
}

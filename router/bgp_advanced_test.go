package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const syntheticBGPSecret = "FixtureAuth123!"

func advancedBGPFixture() Config {
	return Config{BGP: BGP{Enabled: true, ASN: 65001, RouterID: "198.51.100.77", Neighbors: []Neighbor{{Address: "192.0.2.2", RemoteAS: 65002, MaxPrefixes: 1000, UpdateSource: "198.51.100.77", EBGPMultihop: 255, NextHopSelf: true, ExportPrepend: 4, Password: syntheticBGPSecret, Import: []string{"203.0.113.0/24"}, Export: []string{"198.51.100.0/24"}}}}}
}

func TestAdvancedBGPValidation(t *testing.T) {
	if err := validate(advancedBGPFixture()); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"lo", "eth0", "198.51.100.77", ""} {
		c := advancedBGPFixture()
		c.BGP.Neighbors[0].UpdateSource = source
		if err := validate(c); err != nil {
			t.Fatalf("valid source %q rejected: %v", source, err)
		}
	}
	cases := []struct {
		name string
		edit func(*Neighbor)
	}{
		{"source injection", func(n *Neighbor) { n.UpdateSource = "lo\nexit" }},
		{"source IPv6", func(n *Neighbor) { n.UpdateSource = "2001:db8::1" }},
		{"negative TTL", func(n *Neighbor) { n.EBGPMultihop = -1 }},
		{"TTL overflow", func(n *Neighbor) { n.EBGPMultihop = 256 }},
		{"negative prepend", func(n *Neighbor) { n.ExportPrepend = -1 }},
		{"prepend limit", func(n *Neighbor) { n.ExportPrepend = 11 }},
		{"password whitespace", func(n *Neighbor) { n.Password = "bad secret" }},
		{"password newline", func(n *Neighbor) { n.Password = "bad\nrouter bgp 1" }},
		{"password quote", func(n *Neighbor) { n.Password = "bad\"secret" }},
		{"password backslash", func(n *Neighbor) { n.Password = "bad\\secret" }},
		{"password Unicode", func(n *Neighbor) { n.Password = "invalidé" }},
		{"password length", func(n *Neighbor) { n.Password = strings.Repeat("a", 81) }},
		{"clear and replace", func(n *Neighbor) { n.ClearPassword = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := advancedBGPFixture()
			c.BGP.Enabled = false
			tc.edit(&c.BGP.Neighbors[0])
			if err := validate(c); err == nil {
				t.Fatal("invalid advanced value accepted while BGP disabled")
			}
			if _, err := (&Engine{}).plan(c); err == nil {
				t.Fatal("invalid plan accepted")
			}
		})
	}
}

func TestAdvancedBGPFRR(t *testing.T) {
	c := advancedBGPFixture()
	rendered := frrRules(c.BGP)
	for _, want := range []string{"neighbor 192.0.2.2 update-source 198.51.100.77", "neighbor 192.0.2.2 ebgp-multihop 255", "neighbor 192.0.2.2 password " + syntheticBGPSecret, "neighbor 192.0.2.2 next-hop-self", "route-map ND-0-EXPORT permit 10", "match ip address prefix-list ND-0-OUT", "set as-path prepend 65001 65001 65001 65001\n", "neighbor 192.0.2.2 route-map ND-0-EXPORT out"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("missing generated command %q", want)
		}
	}
	if strings.Index(rendered, " ebgp-multihop ") > strings.Index(rendered, " address-family ipv4") {
		t.Fatal("transport settings emitted inside address family")
	}
	c.BGP.Neighbors[0].Disabled = true
	if got := frrRules(c.BGP); strings.Contains(got, syntheticBGPSecret) || strings.Contains(got, "ND-0-EXPORT") || strings.Contains(got, "192.0.2.2") {
		t.Fatal("disabled neighbor leaked runtime commands")
	}
}

func TestBGPSecretResolutionAndClear(t *testing.T) {
	current := advancedBGPFixture()
	public := publicConfig(current)
	if public.BGP.Neighbors[0].Password != "" || !public.BGP.Neighbors[0].PasswordSet || current.BGP.Neighbors[0].Password != syntheticBGPSecret {
		t.Fatal("public configuration leaked secret or mutated current")
	}
	preserved, err := resolveBGPSecrets(public, current)
	if err != nil {
		t.Fatal(err)
	}
	if preserved.BGP.Neighbors[0].Password != syntheticBGPSecret || preserved.BGP.Neighbors[0].PasswordSet {
		t.Fatal("blank input did not preserve internal secret")
	}
	public.BGP.Neighbors[0].ClearPassword = true
	cleared, err := resolveBGPSecrets(public, current)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.BGP.Neighbors[0].Password != "" || cleared.BGP.Neighbors[0].ClearPassword {
		t.Fatal("clear flag was not resolved into persistent absence")
	}
	public.BGP.Neighbors[0].ClearPassword = false
	public.BGP.Neighbors[0].Address = "192.0.2.3"
	renamed, err := resolveBGPSecrets(public, current)
	if err != nil {
		t.Fatal(err)
	}
	if renamed.BGP.Neighbors[0].Password != "" {
		t.Fatal("new peer inherited a different peer's secret")
	}
}

func TestBGPRecursivePlanAndPreviewRedaction(t *testing.T) {
	oldSecret := "FixtureOld456!"
	p := Plan{FRR: frrRules(advancedBGPFixture().BGP), Steps: []Step{{Description: "Write FRR", Do: Command{Sequence: []Command{{Input: " neighbor 192.0.2.2 password " + syntheticBGPSecret + "\n"}}}, Undo: Command{Input: " neighbor 192.0.2.2 password " + oldSecret + "\n", Sequence: []Command{{Args: []string{"example", oldSecret}, Input: oldSecret}}}}}}
	b, err := json.Marshal(publicPlan(p))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), syntheticBGPSecret) || strings.Contains(string(b), oldSecret) {
		t.Fatal("plan exposed new or previous secret")
	}
	if !strings.Contains(p.FRR, syntheticBGPSecret) || !strings.Contains(p.Steps[0].Undo.Input, oldSecret) {
		t.Fatal("redaction modified executable plan")
	}
	c := advancedBGPFixture()
	preview, err := previewConfig(publicConfig(c), c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(preview["frr"], syntheticBGPSecret) || !strings.Contains(preview["frr"], "password [REDACTED]") {
		t.Fatal("CLI preview leaked secret or omitted preserved authentication")
	}
	err = safeBGPError(errors.New("validation rejected "+syntheticBGPSecret), c)
	if strings.Contains(err.Error(), syntheticBGPSecret) {
		t.Fatal("error exposed secret")
	}
}

func TestBGPSecretHTTPAndPersistence(t *testing.T) {
	c := advancedBGPFixture()
	c.BGP.Enabled = false
	e := &Engine{Dir: t.TempDir(), Current: c, Run: func(Command) (string, error) { return "[]", nil }}
	s := &Server{Engine: e, session: "test-session"}
	call := func(path, method, body string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://localhost:9080"+path, strings.NewReader(body))
		if authenticated {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: s.session})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		if strings.Contains(w.Body.String(), syntheticBGPSecret) {
			t.Fatal("HTTP response exposed secret")
		}
		return w
	}
	if w := call("/api/config", "GET", "", false); w.Code != 401 {
		t.Fatal("configuration requires authentication")
	}
	w := call("/api/config", "GET", "", true)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var input Config
	if err := json.Unmarshal(w.Body.Bytes(), &input); err != nil {
		t.Fatal(err)
	}
	if !input.BGP.Neighbors[0].PasswordSet || input.BGP.Neighbors[0].Password != "" {
		t.Fatal("public password status incorrect")
	}
	encode := func(c Config) string { b, _ := json.Marshal(c); return string(b) }
	if w := call("/api/plan", "POST", encode(input), true); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w := call("/api/apply", "POST", encode(input), true); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if e.Pending.Proposed.BGP.Neighbors[0].Password != syntheticBGPSecret {
		t.Fatal("apply did not preserve password")
	}
	if w := call("/api/confirm", "POST", "{}", true); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	input.BGP.Neighbors[0].ClearPassword = true
	if w := call("/api/apply", "POST", encode(input), true); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if e.Pending.Proposed.BGP.Neighbors[0].Password != "" || e.Pending.Proposed.BGP.Neighbors[0].ClearPassword {
		t.Fatal("clear was lost through apply/plan resolution")
	}
	if w := call("/api/config", "GET", "", true); strings.Contains(w.Body.String(), `"passwordSet":true`) {
		t.Fatal("cleared pending password still reported set")
	}
	if w := call("/api/confirm", "POST", "{}", true); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	saved, err := os.ReadFile(filepath.Join(e.Dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), syntheticBGPSecret) || strings.Contains(string(saved), "clearPassword") || strings.Contains(string(saved), "passwordSet") {
		t.Fatal("clear operation persisted secret or operation metadata")
	}
}

func TestBGPRedactsLegacySpacedPasswordsAndOverlappingSecrets(t *testing.T) {
	legacy := "Fixture Legacy Tail789!"
	short, long := "Fixture", "FixtureAuthLong456!"
	p := Plan{FRR: " neighbor 192.0.2.1 password " + short + "\n", Steps: []Step{{Undo: Command{Input: " neighbor 192.0.2.2 password " + legacy + "\r\n neighbor 192.0.2.3 password " + long + "\n", Sequence: []Command{{Args: []string{"example", long, legacy}, Input: legacy}}}}}}
	b, err := json.Marshal(publicPlan(p))
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{legacy, "Legacy Tail789!", long, "AuthLong456!"} {
		if strings.Contains(string(b), fragment) {
			t.Fatalf("plan exposed secret fragment %q", fragment)
		}
	}
	current := Config{BGP: BGP{Neighbors: []Neighbor{{Password: short}, {Password: long}}}}
	err = safeBGPError(errors.New("command rejected "+long), current)
	if strings.Contains(err.Error(), "AuthLong456!") {
		t.Fatal("shorter secret replacement exposed longer secret tail")
	}
	err = safeBGPError(errors.New("invalid: neighbor 192.0.2.2 password " + legacy + "\ncommand failed"))
	if strings.Contains(err.Error(), "Tail789!") {
		t.Fatal("legacy spaced secret leaked through error redaction")
	}
}

func TestLoopbackHostAddressGuard(t *testing.T) {
	if validIface("lo") {
		t.Fatal("generic interface restriction was relaxed")
	}
	if err := validate(Config{Addresses: []Address{{Interface: "lo", CIDR: "198.51.100.77/32"}}}); err != nil {
		t.Fatal("safe loopback host address rejected: ", err)
	}
	for _, cidr := range []string{"198.51.100.77/24", "127.0.0.2/32", "0.0.0.0/32", "0.1.2.3/32", "224.0.0.1/32", "240.1.2.3/32", "255.255.255.255/32", "169.254.1.1/32", "111.1.1.30/32", "111.1.1.254/32", "2001:db8::1/128"} {
		if err := validate(Config{Addresses: []Address{{Interface: "lo", CIDR: cidr}}}); err == nil {
			t.Fatalf("unsafe loopback address accepted: %s", cidr)
		}
	}
	if err := validate(Config{Interfaces: []InterfaceState{{Name: "lo", Disabled: true}}}); err == nil {
		t.Fatal("loopback disable must remain forbidden")
	}
}

func TestKernelLoopbackHostAddress(t *testing.T) {
	e := kernelEngine(t)
	c := Config{Addresses: []Address{{Interface: "lo", CIDR: "198.51.100.77/32"}}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c.Addresses = append([]Address{}, c.Addresses...)
	c.Addresses[0].Disabled = true
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "lo")); strings.Contains(out, "198.51.100.77/32") || !strings.Contains(out, "127.0.0.1/8") {
		t.Fatal("managed host disable changed protected loopback state")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	mustRun(t, cmd("ip", "addr", "del", "198.51.100.77/32", "dev", "lo"))
	if err := e.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "lo")); !strings.Contains(out, "198.51.100.77/32") || !strings.Contains(out, "127.0.0.1/8") {
		t.Fatal("loopback host boot restoration failed")
	}
}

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
	"time"
)

func baseConfig() Config {
	return Config{NAT: NAT{Enabled: true, WAN: "enp130s0f1", LAN: "enp130s0f1", Subnets: []string{"192.168.10.0/24"}}}
}
func TestValidation(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*Config)
		wantErr bool
	}{
		{"valid shared interface", func(c *Config) {}, false},
		{"interface injection", func(c *Config) { c.NAT.WAN = "eth0;reboot" }, true},
		{"NAT all addresses", func(c *Config) { c.NAT.Subnets = []string{"0.0.0.0/0"} }, true},
		{"protect upstream subnet", func(c *Config) { c.NAT.Subnets = []string{"111.1.1.0/24"} }, true},
		{"canonical NAT subnet", func(c *Config) { c.NAT.Subnets = []string{"192.168.10.1/24"} }, true},
		{"invalid VLAN", func(c *Config) { c.VLANs = []VLAN{{Name: "vlan10", Parent: "eth0", ID: 4095}} }, true},
		{"duplicate VLAN", func(c *Config) {
			c.VLANs = []VLAN{{Name: "vlan10", Parent: "eth0", ID: 10}, {Name: "vlan10", Parent: "eth0", ID: 20}}
		}, true},
		{"protected default route", func(c *Config) {
			c.Routes = []Route{{Destination: "0.0.0.0/0", Gateway: "111.1.1.2", Interface: "eth0", Metric: 100}}
		}, true},
		{"route command injection", func(c *Config) {
			c.Routes = []Route{{Destination: "10.0.0.0/8", Gateway: "111.1.1.2\nreboot", Interface: "eth0", Metric: 100}}
		}, true},
		{"bad peer", func(c *Config) {
			c.BGP = BGP{Enabled: true, ASN: 65001, RouterID: "111.1.1.30", Neighbors: []Neighbor{{Address: "111.1.1.1", RemoteAS: 0, MaxPrefixes: 100}}}
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := baseConfig()
			tt.change(&c)
			if got := validate(c); (got != nil) != tt.wantErr {
				t.Fatalf("error=%v wantErr=%v", got, tt.wantErr)
			}
		})
	}
}
func TestNFTRules(t *testing.T) {
	c := baseConfig()
	rules := nftRules(c.NAT)
	for _, want := range []string{"policy drop", "meta nfproto ipv6 counter drop", "ct state established,related", "ip saddr { 192.168.10.0/24 }", "masquerade"} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(rules, "flow add") {
		t.Fatal("offload should default off")
	}
	c.NAT.FlowOffload = true
	rules = nftRules(c.NAT)
	if strings.Count(rules, "flow add") != 1 {
		t.Fatal("shared interface must have one offload rule")
	}
	if strings.Contains(rules, "flush ruleset") {
		t.Fatal("must never flush unrelated tables")
	}
}
func TestBGPFilters(t *testing.T) {
	b := BGP{Enabled: true, ASN: 65001, RouterID: "111.1.1.30", Neighbors: []Neighbor{{Address: "111.1.1.1", RemoteAS: 65002, MaxPrefixes: 100}}}
	s := frrRules(b)
	for _, want := range []string{"bgp ebgp-requires-policy", "ND-0-IN seq 10 deny 0.0.0.0/0 le 32", "ND-0-OUT seq 10 deny 0.0.0.0/0 le 32", "maximum-prefix 100"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s", want)
		}
	}
	if strings.Contains(s, "redistribute") {
		t.Fatal("must not redistribute implicitly")
	}
}

func TestFRRForwardingIsExplicit(t *testing.T) {
	disabled := frrRules(BGP{})
	if !strings.Contains(disabled, "no ip forwarding\n") || !strings.Contains(disabled, "no ipv6 forwarding\n") {
		t.Fatal("FRR omission can enable forwarding during reload")
	}
	enabled := frrRules(BGP{}, true)
	if strings.Contains(enabled, "no ip forwarding\n") || !strings.Contains(enabled, "\nip forwarding\n") || !strings.Contains(enabled, "no ipv6 forwarding\n") {
		t.Fatal("NAT IPv4 and IPv6 forwarding must remain explicit")
	}
}
func TestRollbackReversesSuccessfulOperations(t *testing.T) {
	dir := t.TempDir()
	old := Config{}
	var calls []string
	e := &Engine{Dir: dir, Current: old, Pending: &Journal{Previous: old, Undo: []Command{cmd("first"), cmd("second")}}, Run: func(c Command) (string, error) { calls = append(calls, c.Args[0]); return "", nil }}
	if err := e.save("pending.json", e.Pending); err != nil {
		t.Fatal(err)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ",") != "second,first" {
		t.Fatal(calls)
	}
	if e.Pending != nil {
		t.Fatal("pending not cleared")
	}
	if _, err := os.Stat(filepath.Join(dir, "pending.json")); !os.IsNotExist(err) {
		t.Fatal("journal should be removed")
	}
}
func TestFailedRollbackRetainsJournal(t *testing.T) {
	e := &Engine{Dir: t.TempDir(), Pending: &Journal{Undo: []Command{cmd("bad")}}, Run: func(Command) (string, error) { return "", errors.New("failed") }}
	if err := e.save("pending.json", e.Pending); err != nil {
		t.Fatal(err)
	}
	if e.rollbackLocked() == nil || e.Pending == nil || len(e.Pending.Undo) != 1 {
		t.Fatal("must retain retryable undo after failure")
	}
}
func TestFailedApplyUndoesOnlySucceededSteps(t *testing.T) {
	c := Config{Addresses: []Address{{Interface: "eth0", CIDR: "192.168.10.1/24"}, {Interface: "eth0", CIDR: "192.168.20.1/24"}}}
	var calls []string
	e := &Engine{Dir: t.TempDir(), Run: func(x Command) (string, error) {
		s := strings.Join(x.Args, " ")
		calls = append(calls, s)
		if strings.HasPrefix(s, "ip -j") {
			return "[]", nil
		}
		if s == "ip addr add 192.168.20.1/24 dev eth0" {
			return "", errors.New("injected failure")
		}
		return "", nil
	}}
	if _, err := e.apply(c); err == nil {
		t.Fatal("expected failure")
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "ip addr del 192.168.10.1/24 dev eth0") {
		t.Fatal("first address not rolled back")
	}
	if strings.Contains(joined, "ip addr del 192.168.20.1/24") {
		t.Fatal("failed operation must not be undone")
	}
	if e.Pending != nil {
		t.Fatal("pending should clear")
	}
}
func TestUnmanagedAddressProtected(t *testing.T) {
	e := &Engine{Run: func(Command) (string, error) { return `[{"addr_info":[{"local":"111.1.1.30","prefixlen":24}]}]`, nil }}
	_, err := e.plan(Config{Addresses: []Address{{Interface: "enp130s0f1", CIDR: "111.1.1.30/24"}}})
	if err == nil {
		t.Fatal("must not adopt management address")
	}
}
func TestAuthAndOrigin(t *testing.T) {
	s := &Server{Token: strings.Repeat("a", 32), session: "session", attempts: map[string][]time.Time{}, Engine: &Engine{Dir: t.TempDir()}}
	tests := []struct {
		url, method, origin, host, cookie string
		code                              int
	}{{"/api/config", "GET", "", "localhost:9080", "", 401}, {"/api/config", "GET", "", "evil.example", "session", 403}, {"/api/confirm", "POST", "http://evil.example", "localhost:9080", "session", 403}, {"/api/config", "GET", "", "localhost:9080", "session", 200}}
	for _, tt := range tests {
		r := httptest.NewRequest(tt.method, "http://"+tt.host+tt.url, nil)
		r.Header.Set("Origin", tt.origin)
		if tt.cookie != "" {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: tt.cookie})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		if w.Code != tt.code {
			t.Fatalf("%s: got %d want %d", tt.url, w.Code, tt.code)
		}
	}
}

func TestPublicHTTPSHostAndOrigin(t *testing.T) {
	s := &Server{Token: strings.Repeat("a", 32), session: "session", attempts: map[string][]time.Time{}, PublicHosts: map[string]bool{"111.1.1.30": true}, Engine: &Engine{Dir: t.TempDir()}}
	tests := []struct {
		url, origin, source string
		code                int
	}{
		{"https://111.1.1.30:9443/api/config", "", "10.20.30.40:12000", 200},
		{"https://111.1.1.30:9443/api/config", "", "192.168.99.5:12000", 200},
		{"https://111.1.1.30:9443/api/config", "", "203.0.113.5:12000", 200},
		{"http://111.1.1.30:9080/api/config", "", "10.20.30.40:12000", 403},
		{"https://unknown.example:9443/api/config", "", "10.20.30.40:12000", 403},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", tt.url, nil)
		r.RemoteAddr = tt.source
		r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "session"})
		w := httptest.NewRecorder()
		s.handler(w, r)
		if w.Code != tt.code {
			t.Fatalf("%s from %s: got %d want %d", tt.url, tt.source, w.Code, tt.code)
		}
	}
	for _, origin := range []string{"https://111.1.1.30:9443", "http://111.1.1.30:9443", "https://untrusted.example"} {
		r := httptest.NewRequest("POST", "https://111.1.1.30:9443/api/login", strings.NewReader(`{"token":"`+s.Token+`"}`))
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		s.handler(w, r)
		want := 403
		if origin == "https://111.1.1.30:9443" {
			want = 200
		}
		if w.Code != want {
			t.Fatalf("origin %s: got %d want %d", origin, w.Code, want)
		}
		if want == 200 {
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
				t.Fatal("HTTPS login requires Secure, HttpOnly, strict cookies")
			}
		}
	}
}
func TestDecodeRejectsUnknownAndTrailingJSON(t *testing.T) {
	for _, body := range []string{`{"unexpected":true}`, `{} {}`} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if decode(httptest.NewRecorder(), r, &Config{}) == nil {
			t.Fatalf("must reject %s", body)
		}
	}
}
func TestConfirmExpiredRollsBack(t *testing.T) {
	e := &Engine{Dir: t.TempDir(), Run: func(Command) (string, error) { return "", nil }, Pending: &Journal{Deadline: time.Now().Add(-time.Second)}}
	if err := e.save("pending.json", e.Pending); err != nil {
		t.Fatal(err)
	}
	s := &Server{Engine: e}
	w := httptest.NewRecorder()
	s.api(w, httptest.NewRequest("POST", "http://localhost/api/confirm", strings.NewReader(`{}`)))
	if w.Code != 409 || e.Pending != nil {
		t.Fatal("expired confirmation must roll back")
	}
}
func TestConfigRoundTrip(t *testing.T) {
	c := baseConfig()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var got Config
	if err = json.Unmarshal(b, &got); err != nil || !same(c, got) {
		t.Fatal("config did not round trip")
	}
}

func TestLoginSecretSelection(t *testing.T) {
	strongToken := strings.Repeat("a", 32)
	if got, err := loginSecret(strongToken, "example-pass"); err != nil || got != "example-pass" {
		t.Fatal("configured password must take precedence")
	}
	if got, err := loginSecret(strongToken, ""); err != nil || got != strongToken {
		t.Fatal("legacy generated token must remain supported")
	}
	if _, err := loginSecret("short", ""); err == nil {
		t.Fatal("short legacy token should be rejected")
	}
	if _, err := loginSecret(strongToken, "short"); err == nil {
		t.Fatal("short configured password should be rejected")
	}
	if got, err := loginSecret("", "example-pass"); err != nil || got != "example-pass" {
		t.Fatal("password configuration should not require a token")
	}
}

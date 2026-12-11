package main

import (
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDashboardLoginFromAnyClientSubnet(t *testing.T) {
	token := strings.Repeat("a", 32)
	s := &Server{Engine: &Engine{Current: Config{ManagementAddress: &Address{Interface: "eth0", CIDR: "111.1.1.254/24"}, Addresses: []Address{{Interface: "eth0", CIDR: "192.168.53.254/24"}, {Interface: "eth0", CIDR: "192.168.99.1/24", Disabled: true}}}}, Token: token, session: "fixture", attempts: map[string][]time.Time{}, PublicHosts: map[string]bool{}}
	for _, host := range []string{"111.1.1.254", "192.168.53.254"} {
		for _, source := range []string{"111.1.1.56:1234", "100.100.100.7:1234", "192.168.20.2:1234", "203.0.113.9:1234", "[2001:db8::1]:1234"} {
			r := httptest.NewRequest("POST", "https://"+host+":9443/api/login", strings.NewReader(`{"token":"`+token+`"}`))
			r.TLS = &tls.ConnectionState{}
			r.RemoteAddr = source
			r.Header.Set("Origin", "https://"+host+":9443")
			w := httptest.NewRecorder()
			s.handler(w, r)
			if w.Code != 200 {
				t.Fatal(source, w.Code, w.Body.String())
			}
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
				t.Fatal("login protection lost", cookies)
			}
		}
	}
	if s.managementHostAllowed("192.168.99.1") {
		t.Fatal("disabled address accepted")
	}
	r := httptest.NewRequest("POST", "https://evil.example:9443/api/login", strings.NewReader(`{"token":"`+token+`"}`))
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	s.handler(w, r)
	if w.Code != 403 {
		t.Fatal("arbitrary destination host allowed", w.Code)
	}
	r = httptest.NewRequest("POST", "https://111.1.1.254:9443/api/login", strings.NewReader(`{"token":"wrong"}`))
	r.TLS = &tls.ConnectionState{}
	w = httptest.NewRecorder()
	s.handler(w, r)
	if w.Code != 401 {
		t.Fatal("authentication lost", w.Code)
	}
}

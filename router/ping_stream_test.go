package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestContinuousPingValidationAndArgs(t *testing.T) {
	for _, interval := range []int{100, 250, 1000, 60000} {
		if err := validatePingStream(pingStreamRequest{Target: "::1", Interface: "lo", IntervalMS: interval}); err != nil {
			t.Fatal(err)
		}
	}
	for _, interval := range []int{-1, 0, 99, 60001} {
		if validatePingStream(pingStreamRequest{Target: "127.0.0.1", IntervalMS: interval}) == nil {
			t.Fatal("unsafe interval accepted", interval)
		}
	}
	for _, target := range []string{"-f", "127.0.0.1;id", "a..b", "example.com\n-f"} {
		if validatePingStream(pingStreamRequest{Target: target, IntervalMS: 1000}) == nil {
			t.Fatal("unsafe target accepted")
		}
	}
	if validatePingStream(pingStreamRequest{Target: "127.0.0.1", Interface: "lo;id", IntervalMS: 1000}) == nil {
		t.Fatal("unsafe interface accepted")
	}
	args := pingStreamArgs(pingStreamRequest{Interface: "lo", IntervalMS: 250}, "127.0.0.1")
	if !reflect.DeepEqual(args, []string{"-n", "-D", "-O", "-i", "0.250", "-W", "1", "-I", "lo", "--", "127.0.0.1"}) {
		t.Fatal(args)
	}
}

func pingHTTP(t *testing.T, s *Server, method, body string, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "http://localhost/api/tools/ping/stream", strings.NewReader(body))
	if auth {
		r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "test"})
	}
	w := httptest.NewRecorder()
	s.handler(w, r)
	return w
}
func TestContinuousPingAccessAndConcurrency(t *testing.T) {
	s := &Server{Engine: &Engine{}, session: "test"}
	if w := pingHTTP(t, s, "POST", `{}`, false); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := pingHTTP(t, s, "GET", `{}`, true); w.Code != 405 {
		t.Fatal(w.Code)
	}
	for _, body := range []string{`{}`, `{"target":"127.0.0.1","intervalMs":1}`, `{"target":"127.0.0.1","intervalMs":100.5}`, `{"target":"127.0.0.1","intervalMs":1000,"interface":"does-not-exist"}`} {
		if w := pingHTTP(t, s, "POST", body, true); w.Code != 400 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	s.Diagnostics.ping.Lock()
	defer s.Diagnostics.ping.Unlock()
	if w := pingHTTP(t, s, "POST", `{"target":"127.0.0.1","intervalMs":1000}`, true); w.Code != 429 {
		t.Fatal(w.Code)
	}
	r := httptest.NewRequest("POST", "http://localhost/api/tools/ping/stream", strings.NewReader(`{}`))
	r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "test"})
	r.Header.Set("Origin", "http://other-host")
	w := httptest.NewRecorder()
	s.handler(w, r)
	if w.Code != 403 {
		t.Fatal("cross-origin diagnostic accepted", w.Code)
	}
}

func waitPingReleased(t *testing.T, s *Server) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		if s.Diagnostics.ping.TryLock() {
			s.Diagnostics.ping.Unlock()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("ping process/session remained after browser disconnect")
}

func TestContinuousPingNativeLifetimeAndHeartbeats(t *testing.T) {
	if os.Getenv("FIBER_TEST_PING_STREAM") != "1" {
		t.Skip("explicit loopback-only native diagnostic test")
	}
	for _, secure := range []bool{false, true} {
		s := &Server{Engine: &Engine{}, session: "test"}
		server := httptest.NewUnstartedServer(http.HandlerFunc(s.handler))
		server.Config.WriteTimeout = 200 * time.Millisecond
		if secure {
			server.EnableHTTP2 = true
			server.StartTLS()
		} else {
			server.Start()
		}
		defer server.Close()
		for _, interval := range []int{1000, 60000} {
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			req, _ := http.NewRequestWithContext(ctx, "POST", server.URL+"/api/tools/ping/stream", strings.NewReader(`{"target":"127.0.0.1","interface":"lo","intervalMs":`+strconvI(interval)+`}`))
			req.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "test"})
			started := time.Now()
			response, err := server.Client().Do(req)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			if secure && response.ProtoMajor != 2 {
				cancel()
				response.Body.Close()
				t.Fatal("TLS test did not exercise HTTP/2")
			}
			if response.StatusCode != 200 || !strings.Contains(response.Header.Get("Content-Type"), "ndjson") {
				cancel()
				response.Body.Close()
				t.Fatal("stream unavailable", response.StatusCode)
			}
			scanner := bufio.NewScanner(response.Body)
			found := false
			for scanner.Scan() {
				var event map[string]any
				if json.Unmarshal(scanner.Bytes(), &event) != nil {
					t.Fatal("invalid stream JSON")
				}
				if interval == 1000 && event["event"] == "line" && strings.Contains(event["output"].(string), "icmp_seq=2") {
					found = true
					break
				}
				if interval == 60000 && event["event"] == "heartbeat" {
					found = true
					break
				}
			}
			cancel()
			response.Body.Close()
			if !found {
				t.Fatal("stream ended before next reply/heartbeat", scanner.Err())
			}
			if time.Since(started) < 200*time.Millisecond {
				t.Fatal("did not exercise response timeout renewal")
			}
			waitPingReleased(t, s)
		}
	}
}
func strconvI(n int) string { b, _ := json.Marshal(n); return string(b) }

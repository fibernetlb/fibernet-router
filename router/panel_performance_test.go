package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func canonicalPrefixReference(rows []string) ([]string, error) {
	prefixes := []netip.Prefix{}
	seen := map[netip.Prefix]bool{}
	for _, text := range rows {
		p, err := netip.ParsePrefix(text)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
			return nil, errors.New("ASN provider returned an invalid IPv4 prefix")
		}
		p = p.Masked()
		if !seen[p] {
			prefixes = append(prefixes, p)
			seen[p] = true
		}
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Bits() != prefixes[j].Bits() {
			return prefixes[i].Bits() < prefixes[j].Bits()
		}
		return prefixes[i].Addr().Less(prefixes[j].Addr())
	})
	accepted := map[netip.Prefix]bool{}
	out := []string{}
	for _, p := range prefixes {
		covered := false
		for bits := 1; bits < p.Bits(); bits++ {
			if accepted[netip.PrefixFrom(p.Addr(), bits).Masked()] {
				covered = true
				break
			}
		}
		if !covered {
			accepted[p] = true
			out = append(out, p.String())
		}
	}
	if len(out) > 8192 {
		return nil, errors.New("resolved ASN list exceeds 8,192 IPv4 subnets; use fewer ASNs")
	}
	return out, nil
}
func TestFastCanonicalPrefixesMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	cases := [][]string{nil, {}, {"192.0.2.0/25", "192.0.2.128/25"}, {"192.0.2.77/24", "192.0.2.0/25", "192.0.2.0/24"}, {"0.0.0.0/0"}, {"::1/128"}, {"bad"}}
	for n := 0; n < 120; n++ {
		rows := []string{}
		for i := 0; i < 250; i++ {
			a := rng.Uint32()
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}), 1+rng.Intn(32))
			rows = append(rows, p.String())
			if i%4 == 0 {
				rows = append(rows, p.Masked().String())
			}
		}
		cases = append(cases, rows)
	}
	large := []string{}
	for i := 0; i < 8193; i++ {
		large = append(large, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	cases = append(cases, large, append(append([]string{}, large...), "10.0.0.0/8"))
	for _, rows := range cases {
		got, err := canonicalASNPrefixes(rows)
		want, oldErr := canonicalPrefixReference(rows)
		if (err == nil) != (oldErr == nil) || err != nil && err.Error() != oldErr.Error() || !reflect.DeepEqual(got, want) {
			t.Fatal("prefix output or validation changed", got, want, err, oldErr)
		}
	}
}
func TestPreviewDoesNotBlockStatusOrReturnStalePlan(t *testing.T) {
	for _, change := range []bool{false, true} {
		t.Run(fmt.Sprint(change), func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			e := &Engine{Dir: t.TempDir(), Run: func(Command) (string, error) {
				once.Do(func() { close(started) })
				<-release
				return "", errors.New("read-only fixture")
			}}
			s := &Server{Engine: e, session: "fixture"}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				r := httptest.NewRequest("POST", "http://localhost/api/plan", strings.NewReader(func() string { raw, _ := json.Marshal(baseConfig()); return string(raw) }()))
				r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "fixture"})
				w := httptest.NewRecorder()
				s.handler(w, r)
				done <- w
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("planner not reached")
			}
			statusDone := make(chan int, 1)
			go func() {
				r := httptest.NewRequest("GET", "http://localhost/api/status", nil)
				r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "fixture"})
				w := httptest.NewRecorder()
				s.handler(w, r)
				statusDone <- w.Code
			}()
			select {
			case code := <-statusDone:
				if code != 200 {
					t.Fatal(code)
				}
			case <-time.After(time.Second):
				close(release)
				t.Fatal("status blocked on preview")
			}
			if change {
				e.mu.Lock()
				e.Current.Interfaces = []InterfaceState{{Name: "eth0"}}
				e.mu.Unlock()
			}
			close(release)
			w := <-done
			if change && w.Code != 409 {
				t.Fatal("stale preview accepted", w.Code, w.Body.String())
			}
			if e.Pending != nil {
				t.Fatal("preview applied a transaction")
			}
		})
	}
}

type blockedConfigWriter struct {
	header  http.Header
	started chan struct{}
	release chan struct{}
}

func (w *blockedConfigWriter) Header() http.Header { return w.header }
func (w *blockedConfigWriter) WriteHeader(int)     {}
func (w *blockedConfigWriter) Write(p []byte) (int, error) {
	close(w.started)
	<-w.release
	return len(p), nil
}
func TestConfigSlowClientDoesNotHoldRoutingLock(t *testing.T) {
	e := &Engine{Dir: t.TempDir()}
	s := &Server{Engine: e, session: "fixture"}
	w := &blockedConfigWriter{header: make(http.Header), started: make(chan struct{}), release: make(chan struct{})}
	r := httptest.NewRequest("GET", "http://localhost/api/config", nil)
	r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "fixture"})
	done := make(chan struct{})
	go func() { s.handler(w, r); close(done) }()
	<-w.started
	unlocked := e.mu.TryLock()
	if unlocked {
		e.mu.Unlock()
	}
	close(w.release)
	<-done
	if !unlocked {
		t.Fatal("slow config transfer blocked Engine.mu")
	}
}
func TestPreviewCancellationAndJSONCompression(t *testing.T) {
	e := &Engine{Dir: t.TempDir(), Run: func(Command) (string, error) { t.Fatal("cancelled preview executed native command"); return "", nil }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.previewPlan(ctx, Config{}, ""); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://localhost/api/status", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	v := map[string]string{"text": strings.Repeat("traffic ", 2000)}
	replyDashboardConfig(w, r, v)
	if w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Header())
	}
	reader, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(reader)
	var got map[string]string
	if json.Unmarshal(raw, &got) != nil || !reflect.DeepEqual(got, v) {
		t.Fatal("compressed response changed")
	}
}
func TestCanonicalPrefixCacheFreshnessIsolationAndBound(t *testing.T) {
	rows := []string{}
	for i := 0; i < 100; i++ {
		rows = append(rows, fmt.Sprintf("10.%d.0.0/24", i))
	}
	first, err := canonicalASNPrefixes(rows)
	if err != nil {
		t.Fatal(err)
	}
	first[0] = "CORRUPTED"
	again, _ := canonicalASNPrefixes(rows)
	if again[0] == "CORRUPTED" {
		t.Fatal("cache array aliased caller")
	}
	rows[0] = "11.0.0.0/24"
	changed, _ := canonicalASNPrefixes(rows)
	if reflect.DeepEqual(again, changed) {
		t.Fatal("updated address list reused old cache")
	}
	for n := 0; n < 80; n++ {
		rows[0] = fmt.Sprintf("12.%d.0.0/24", n)
		if _, err := canonicalASNPrefixes(rows); err != nil {
			t.Fatal(err)
		}
	}
	canonicalPrefixCache.Lock()
	defer canonicalPrefixCache.Unlock()
	if len(canonicalPrefixCache.Entries) > canonicalCacheEntries || canonicalPrefixCache.Bytes > canonicalCacheBytes {
		t.Fatal("unbounded prefix cache")
	}
}

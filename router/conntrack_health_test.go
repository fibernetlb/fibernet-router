package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConntrackPressureHysteresis(t *testing.T) {
	for _, test := range []struct {
		percent   float64
		old, want string
	}{{49, "", "healthy"}, {50, "healthy", "warning"}, {48, "warning", "warning"}, {44, "warning", "healthy"}, {75, "warning", "critical"}, {72, "critical", "critical"}, {69, "critical", "warning"}, {90, "critical", "emergency"}, {87, "emergency", "emergency"}, {84, "emergency", "critical"}} {
		if got := conntrackPressure(test.percent, test.old); got != test.want {
			t.Fatal(test, got)
		}
	}
}
func TestConntrackHistorySavesPeaksAndCounterBaselines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	h := newConntrackHealth(path, false)
	h.Boot = "test"
	at := time.Unix(1800000000, 0)
	h.record(at, 100000, 1000000, 262144, conntrackCounters{Drops: 2500000}, nil)
	if h.Data.Latest.DropDelta != 0 {
		t.Fatal("historical drops reported as new")
	}
	h.record(at.Add(5*time.Second), 900000, 1000000, 262144, conntrackCounters{Drops: 2500017}, nil)
	h.record(at.Add(10*time.Second), 200000, 1000000, 262144, conntrackCounters{Drops: 2500017}, nil)
	if len(h.Data.History) != 1 || h.Data.History[0].PeakCount != 900000 || h.Data.History[0].PeakPercent != 90 || h.Data.History[0].Drops != 17 {
		t.Fatal("spike was averaged away", h.Data.History)
	}
	summary := h.summaryLocked(at.Add(10 * time.Second))
	if !summary.RecentDrops || summary.Pressure != "healthy" || summary.PeakUsage24h != 90 {
		t.Fatal(summary)
	}
	h.close()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("history permissions", err)
	}
	restored := newConntrackHealth(path, false)
	restored.Boot = "test"
	restored.record(at.Add(15*time.Second), 250000, 1000000, 262144, conntrackCounters{Drops: 2500019}, nil)
	if restored.Data.Latest.DropDelta != 2 || len(restored.Data.History) != 1 {
		t.Fatal("restart lost baseline or history", restored.Data)
	}
	restored.close()
}
func TestConntrackCounterErrorResetAndReboot(t *testing.T) {
	h := newConntrackHealth(filepath.Join(t.TempDir(), "health.json"), true)
	h.Boot = "first"
	at := time.Unix(1800000000, 0)
	h.record(at, 100, 1000, 100, conntrackCounters{Drops: 10}, nil)
	h.record(at.Add(5*time.Second), 150, 1000, 100, conntrackCounters{}, errors.New("read failed"))
	if h.Data.Latest.CountersReady || h.Data.Latest.CounterError == "" {
		t.Fatal("counter error hidden")
	}
	h.record(at.Add(10*time.Second), 200, 1000, 100, conntrackCounters{Drops: 12}, nil)
	if h.Data.Latest.DropDelta != 2 || h.Data.Latest.CounterSeconds != 10 {
		t.Fatal("lost gap semantics", h.Data.Latest)
	}
	h.record(at.Add(15*time.Second), 100, 1000, 100, conntrackCounters{Drops: 1}, nil)
	if h.Data.Latest.DropDelta != 0 {
		t.Fatal("counter reset fabricated drops")
	}
	h.Boot = "second"
	h.record(at.Add(20*time.Second), 100, 1000, 100, conntrackCounters{}, errors.New("first sample unavailable"))
	h.record(at.Add(25*time.Second), 100, 1000, 100, conntrackCounters{Drops: 25}, nil)
	if h.Data.Latest.DropDelta != 0 {
		t.Fatal("new boot reused previous counter baseline")
	}
}
func TestConntrackHistoryRetentionAndCorruptFileProtection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	h := newConntrackHealth(path, true)
	at := time.Unix(1800000000, 0)
	for i := 0; i < 8*24*60; i++ {
		h.record(at.Add(time.Duration(i)*time.Minute), 100, 1000, 100, conntrackCounters{}, nil)
	}
	if len(h.Data.History) > conntrackHistoryLimit || len(h.Data.History) < 10000 {
		t.Fatal("retention unbounded or lost", len(h.Data.History))
	}
	if err := validateConntrackHealth(h.Data); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 120; i++ {
		at = at.Add(9 * 24 * time.Hour)
		h.record(at, 900, 1000, 100, conntrackCounters{}, nil)
		h.record(at.Add(5*time.Second), 100, 1000, 100, conntrackCounters{}, nil)
	}
	if len(h.Data.Events) != 100 {
		t.Fatal("event retention unbounded", len(h.Data.Events))
	}
	bad := []byte("corrupt original")
	os.WriteFile(path, bad, 0600)
	h = newConntrackHealth(path, false)
	h.record(time.Now(), 100, 1000, 100, conntrackCounters{}, nil)
	h.close()
	raw, _ := os.ReadFile(path)
	if string(raw) != string(bad) || !h.LoadFailed {
		t.Fatal("corrupt history overwritten")
	}
}
func TestConntrackHealthAPIAccessAndReadOnly(t *testing.T) {
	s := &Server{Engine: &Engine{}, session: "fixture", ConntrackHealth: newConntrackHealth(filepath.Join(t.TempDir(), "health.json"), true)}
	call := func(method, path string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://localhost:9080"+path, nil)
		if auth {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "fixture"})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		return w
	}
	if w := call("GET", "/api/conntrack/health", false); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := call("POST", "/api/conntrack/health", true); w.Code != 405 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "/api/conntrack/health?window=bad", true); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "/api/conntrack/health?window=week", true); w.Code != 200 || !strings.Contains(w.Body.String(), `"history":[]`) {
		t.Fatal(w.Code, w.Body.String())
	}
}
func TestReviewConntrackHealthLowCostReadOnly(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_CONNTRACK_COUNTERS") != "1" {
		t.Skip("explicit read-only review")
	}
	h := newConntrackHealth(filepath.Join(t.TempDir(), "health.json"), true)
	start := time.Now()
	for i := 0; i < 10; i++ {
		h.sample(context.Background())
	}
	if !h.summary().Ready || h.summary().CounterError != "" {
		t.Fatal(h.summary())
	}
	fmt.Printf("Ten read-only gauge/counter samples in %s; no flow dump, flow deletion or sysctl mutation\n", time.Since(start))
}

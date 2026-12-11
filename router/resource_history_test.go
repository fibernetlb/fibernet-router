package main

import (
	"bytes"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resourceFixture(at time.Time, cpu float64) resourceObservation {
	out := resourceObservation{At: at}
	values := [resourceMetricCount]float64{cpu, math.Min(100, cpu+10), 8 << 30, 24 << 30, 32 << 30, 1 << 30, 8 << 30, .1, .2, .3}
	for i, value := range values {
		out.Values[i] = resourceNumber(value)
	}
	return out
}
func TestResourceHistoryWeightedAveragesAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resource-history.json")
	h := newResourceHistory(path, false)
	base := time.Unix(1800000000/300*300+295, 0)
	h.record(resourceFixture(base, 20))
	h.record(resourceFixture(base.Add(10*time.Second), 40))
	h.record(resourceFixture(base.Add(30*time.Second), 80))
	rows := h.Data.Periods["daily"]
	if len(rows) != 2 || rows[0].Seconds[resourceCPU] != 5 || rows[1].Seconds[resourceCPU] != 25 {
		t.Fatalf("bucket boundaries %+v", rows)
	}
	graph := h.view("cpu", "daily", base.Add(30*time.Second)).Resources[0].Graphs[0]
	if math.Abs(graph.Series[0].Average-2000.0/30) > 1e-6 || graph.Series[0].Max != 72 || graph.Series[0].Current != 72 || graph.Coverage != 30 {
		t.Fatalf("weighted stats %+v", graph)
	}
	h.flush()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("history permissions", err)
	}
	restored := newResourceHistory(path, false)
	if restored.StorageError != "" || len(restored.Data.Periods["daily"]) != 2 {
		t.Fatal("history not restored", restored.StorageError)
	}
	restored.record(resourceFixture(base.Add(time.Hour), 50))
	again := restored.view("cpu", "daily", base.Add(time.Hour)).Resources[0].Graphs[0]
	if again.Coverage != 30 {
		t.Fatal("restart bridged a gap", again.Coverage)
	}
	restored.record(resourceFixture(base.Add(time.Hour+2*time.Second), 50))
	if got := restored.view("cpu", "daily", base.Add(time.Hour+2*time.Second)).Resources[0].Graphs[0].Coverage; got != 32 {
		t.Fatal(got)
	}
	if err := validateResourceDisk(restored.Data); err != nil {
		t.Fatal(err)
	}
}
func TestResourceHistoryGaugeMissingValuesAndClock(t *testing.T) {
	h := newResourceHistory(filepath.Join(t.TempDir(), "history.json"), true)
	at := time.Unix(1800000000, 0)
	h.record(resourceFixture(at, 10))
	next := resourceFixture(at.Add(2*time.Second), 20)
	next.Values[resourceMemoryUsed] = nil
	h.record(next)
	next = resourceFixture(at.Add(4*time.Second), 30)
	h.record(next)
	graph := h.view("ram", "daily", at.Add(4*time.Second)).Resources[0].Graphs[0]
	if graph.Series[0].Coverage != 0 || graph.Series[1].Coverage != 4 {
		t.Fatal("missing memory was invented", graph.Series)
	}
	h.record(resourceFixture(at.Add(6*time.Second), 40))
	if h.view("ram", "daily", at.Add(6*time.Second)).Resources[0].Graphs[0].Series[0].Coverage != 2 {
		t.Fatal("memory did not resume")
	}
	before := h.Data.Periods["daily"][0].Seconds[resourceCPU]
	h.record(resourceFixture(at.Add(-time.Minute), 50))
	h.record(resourceFixture(at.Add(-time.Minute+2*time.Second), 50))
	if h.Data.Periods["daily"][0].Seconds[resourceCPU] != before {
		t.Fatal("clock regression corrupted history")
	}
	if err := validateResourceDisk(h.Data); err != nil {
		t.Fatal(err)
	}
}
func TestResourceHistoryRetentionReadOnlyAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	h := newResourceHistory(path, true)
	base := time.Unix(1700000000, 0)
	for day := 0; day < 400; day++ {
		at := base.Add(time.Duration(day) * 24 * time.Hour)
		h.record(resourceFixture(at, 20))
		h.record(resourceFixture(at.Add(2*time.Second), 40))
	}
	if err := validateResourceDisk(h.Data); err != nil {
		t.Fatal(err)
	}
	for _, period := range trafficPeriods {
		if len(h.Data.Periods[period.Key]) > int(period.Window/period.Step)+2 {
			t.Fatal("unbounded history")
		}
	}
	h.flush()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("read-only history wrote a file")
	}
	original := []byte("broken history")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	corrupt := newResourceHistory(path, false)
	corrupt.record(resourceFixture(time.Now(), 20))
	corrupt.flush()
	contents, _ := os.ReadFile(path)
	if corrupt.StorageError == "" || !bytes.Equal(contents, original) {
		t.Fatal("corrupt file overwritten")
	}
}
func TestResourceGaugeSamplerOnlyReadsSmallProcFiles(t *testing.T) {
	stat := "cpu0 10 0 0 90 0 0 0 0\ncpu1 10 0 0 90 0 0 0 0\n"
	reads := map[string]int{}
	sampler := resourceGaugeSampler{Read: func(path string) string {
		reads[path]++
		switch path {
		case "/proc/stat":
			return stat
		case "/proc/meminfo":
			return "MemTotal: 33554432 kB\nMemAvailable: 25165824 kB\nSwapTotal: 8388608 kB\nSwapFree: 7340032 kB\n"
		case "/proc/loadavg":
			return "0.10 0.20 0.30 1/100 20"
		default:
			t.Fatal("unexpected read", path)
			return ""
		}
	}}
	at := time.Now()
	first := sampler.sample(at)
	if first.Values[resourceCPU] != nil {
		t.Fatal("first CPU reading invented a rate")
	}
	stat = "cpu0 30 0 0 170 0 0 0 0\ncpu1 90 0 0 110 0 0 0 0\n"
	next := sampler.sample(at.Add(2 * time.Second))
	if *next.Values[resourceCPU] != 50 || *next.Values[resourcePeakCPU] != 80 || *next.Values[resourceMemoryUsed] != 8<<30 || *next.Values[resourceSwapUsed] != 1<<30 || *next.Values[resourceLoad15] != .3 {
		t.Fatal(next)
	}
	stat = "cpu0 50 0 0 250 0 0 0 0\ncpu1 170 0 0 130 0 0 0 0\ncpu2 999999 0 0 1 0 0 0 0\n"
	next = sampler.sample(at.Add(4 * time.Second))
	if *next.Values[resourceCPU] != 50 || *next.Values[resourcePeakCPU] != 80 {
		t.Fatal("new CPU caused a false spike", next)
	}
	if len(reads) != 3 || reads["/proc/stat"] != 3 || reads["/proc/meminfo"] != 3 || reads["/proc/loadavg"] != 3 {
		t.Fatal(reads)
	}
}
func TestSavedResourcesContinueWithoutDashboardWork(t *testing.T) {
	commands := 0
	s := &Server{Engine: &Engine{Dir: t.TempDir(), Run: func(Command) (string, error) { commands++; return "[]", nil }}, ResourceHistory: newResourceHistory(filepath.Join(t.TempDir(), "resources.json"), true)}
	s.Metrics.At = time.Now().Add(-time.Hour)
	oldAt := s.Metrics.At
	first, _ := s.sampleMonitorCycle(false, Metrics{}, CPU{}, nil, true)
	time.Sleep(10 * time.Millisecond)
	s.sampleMonitorCycle(false, first, CPU{}, nil, true)
	if commands != 0 || !s.Metrics.At.Equal(oldAt) || s.ResourceHistory.Data.FirstSeen == 0 || len(s.ResourceHistory.Data.Periods["daily"]) == 0 {
		t.Fatal("idle resource history woke heavy monitoring or did not collect", commands)
	}
}
func TestResourceHistoryAPIAuthenticationAndValidation(t *testing.T) {
	history := newResourceHistory(filepath.Join(t.TempDir(), "resources.json"), true)
	s := &Server{session: "allowed", Engine: &Engine{Dir: t.TempDir()}, ResourceHistory: history, PublicHosts: map[string]bool{}}
	request := func(path string, authenticated bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://localhost"+path, nil)
		if authenticated {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "allowed"})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		return w
	}
	if w := request("/api/resource-history", false); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, path := range []string{"/api/resource-history?resource=bad", "/api/resource-history?resource=cpu&period=bad"} {
		if w := request(path, true); w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	w := request("/api/resource-history?resource=all&period=daily", true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"resources"`) || !s.dashboardSeenAt.IsZero() {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	historyServer := &Server{ResourceHistory: history}
	historyServer.resourceHistoryAPI(w, httptest.NewRequest(http.MethodPost, "/api/resource-history", nil))
	if w.Code != 405 {
		t.Fatal(w.Code)
	}
}

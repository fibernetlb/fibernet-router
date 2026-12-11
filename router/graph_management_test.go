package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func graphServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	s := &Server{Engine: &Engine{Dir: dir, Run: func(Command) (string, error) { t.Fatal("graph management issued a network command"); return "", nil }}, session: "ok"}
	s.Graphs = newGraphRegistry(filepath.Join(dir, "graphs.json"), false)
	s.TrafficHistory = newTrafficHistory(filepath.Join(dir, "traffic.json"), false)
	s.ResourceHistory = newResourceHistory(filepath.Join(dir, "resources.json"), false)
	s.attachGraphHistory(s.TrafficHistory, "interfaces", 0)
	s.attachResourceGraphs()
	s.Metrics.Interfaces = []InterfaceMetric{{Name: "eth0"}, {Name: "eth1"}}
	return s
}
func graphRequest(t *testing.T, s *Server, method string, body any, auth bool) int {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, "http://localhost/api/graphs", bytes.NewReader(raw))
	if auth {
		r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "ok"})
	}
	w := httptest.NewRecorder()
	s.handler(w, r)
	return w.Code
}
func graphChange(t *testing.T, s *Server, action string, g graphRef, want int) {
	t.Helper()
	body := map[string]any{"action": action, "kind": g.Kind, "id": g.ID, "profileId": g.ProfileID, "revision": graphRevision(s.Graphs.snapshot()), "deleteHistory": true}
	if got := graphRequest(t, s, "POST", body, true); got != want {
		t.Fatalf("%s returned %d want %d", action, got, want)
	}
}
func TestGraphRemovalPersistenceAndFreshAdd(t *testing.T) {
	s := graphServer(t)
	base := time.Unix(1800000000, 0)
	record := func(at time.Time, n uint64) {
		s.TrafficHistory.record(Metrics{At: at, Interfaces: []InterfaceMetric{{Name: "eth0", Index: 1, RxBytes: n, TxBytes: n}, {Name: "eth1", Index: 2, RxBytes: n}}})
	}
	record(base, 0)
	record(base.Add(5*time.Second), 5000000)
	g := graphRef{Kind: "interfaces", ID: "eth0"}
	graphChange(t, s, "remove", g, 200)
	if s.Graphs.allowed("interfaces", 0, "eth0") || s.TrafficHistory.Data.Interfaces["eth0"] != nil {
		t.Fatal("graph remained after removal")
	}
	record(base.Add(10*time.Second), 10000000)
	if s.TrafficHistory.Data.Interfaces["eth0"] != nil {
		t.Fatal("collector immediately recreated removed graph")
	}
	s.TrafficHistory.flush()
	disk := newTrafficHistory(s.TrafficHistory.Path, false)
	if disk.Data.Interfaces["eth0"] != nil || disk.Data.Interfaces["eth1"] == nil {
		t.Fatal("deletion failed or unrelated history deleted")
	}
	restored := newGraphRegistry(s.Graphs.Path, false)
	if restored.allowed("interfaces", 0, "eth0") {
		t.Fatal("collection exclusion lost on restart")
	}
	s.Graphs = restored
	s.attachGraphHistory(s.TrafficHistory, "interfaces", 0)
	graphChange(t, s, "add", g, 200)
	record(base.Add(15*time.Second), 15000000)
	if rows := s.TrafficHistory.Data.Interfaces["eth0"].Periods["daily"]; len(rows) != 0 {
		t.Fatal("old counters invented fresh history", rows)
	}
	record(base.Add(20*time.Second), 20000000)
	graphs := s.TrafficHistory.view("eth0", base.Add(20*time.Second)).(map[string]any)["graphs"].([]trafficGraph)
	if len(graphs) != 4 || graphs[0].AvgIn != 8e6 || graphs[0].Coverage != 5 {
		t.Fatal("fresh baseline inaccurate", graphs)
	}
}
func TestResourceGraphDeletionIsIsolated(t *testing.T) {
	s := graphServer(t)
	base := time.Unix(1800000000, 0)
	s.ResourceHistory.record(resourceFixture(base, 20))
	s.ResourceHistory.record(resourceFixture(base.Add(5*time.Second), 40))
	g := graphRef{Kind: "resources", ID: "cpu"}
	graphChange(t, s, "remove", g, 200)
	s.ResourceHistory.record(resourceFixture(base.Add(10*time.Second), 90))
	for _, rows := range s.ResourceHistory.Data.Periods {
		for _, b := range rows {
			if b.Seconds[resourceCPU] != 0 || b.Seconds[resourcePeakCPU] != 0 || b.Totals[resourceCPU] != 0 {
				t.Fatal("CPU history recreated")
			}
			if b.Seconds[resourceMemoryUsed] <= 0 {
				t.Fatal("RAM history removed with CPU")
			}
		}
	}
	s.ResourceHistory.flush()
	loaded := newResourceHistory(s.ResourceHistory.Path, false)
	if loaded.StorageError != "" {
		t.Fatal(loaded.StorageError)
	}
	graphChange(t, s, "add", g, 200)
	s.ResourceHistory.record(resourceFixture(base.Add(15*time.Second), 50))
	for _, b := range s.ResourceHistory.Data.Periods["daily"] {
		if b.Seconds[resourceCPU] != 0 {
			t.Fatal("first added sample bridged removed period")
		}
	}
	s.ResourceHistory.record(resourceFixture(base.Add(20*time.Second), 60))
	if s.ResourceHistory.Data.Periods["daily"][0].Seconds[resourceCPU] != 5 {
		t.Fatal("fresh CPU samples missing")
	}
}
func TestGraphAuthConfirmationRevisionAndStorageSafety(t *testing.T) {
	s := graphServer(t)
	if graphRequest(t, s, "GET", nil, false) != 401 {
		t.Fatal("catalog exposed without login")
	}
	if graphRequest(t, s, "DELETE", nil, true) != 405 {
		t.Fatal("unexpected deletion method")
	}
	g := graphRef{Kind: "interfaces", ID: "eth0"}
	body := map[string]any{"action": "remove", "kind": g.Kind, "id": g.ID, "revision": graphRevision(s.Graphs.snapshot())}
	if graphRequest(t, s, "POST", body, true) != 400 {
		t.Fatal("deletion without explicit confirmation accepted")
	}
	body["deleteHistory"] = true
	body["revision"] = "stale"
	if graphRequest(t, s, "POST", body, true) != 409 {
		t.Fatal("stale edit accepted")
	}
	body["revision"] = graphRevision(s.Graphs.snapshot())
	s.Demo = true
	if graphRequest(t, s, "POST", body, true) != 403 {
		t.Fatal("read-only mutation accepted")
	}
	s.Demo = false
	s.Graphs.Path = filepath.Join(t.TempDir(), "missing", "graphs.json")
	if graphRequest(t, s, "POST", body, true) != 500 || !s.Graphs.allowed("interfaces", 0, "eth0") {
		t.Fatal("failed settings write changed collection")
	}
}
func TestGraphSortAndCorruptPreferences(t *testing.T) {
	s := graphServer(t)
	body := map[string]any{"action": "sort", "order": "desc", "revision": graphRevision(s.Graphs.snapshot())}
	if graphRequest(t, s, "POST", body, true) != 200 || s.Graphs.snapshot().Order != "desc" {
		t.Fatal("descending order not saved")
	}
	if newGraphRegistry(s.Graphs.Path, false).snapshot().Order != "desc" {
		t.Fatal("sort preference lost on restart")
	}
	raw := []byte("broken original")
	os.WriteFile(s.Graphs.Path, raw, 0600)
	r := newGraphRegistry(s.Graphs.Path, false)
	if r.error() == "" || r.allowed("interfaces", 0, "eth0") {
		t.Fatal("corrupt settings silently recreated graphs")
	}
	after, _ := os.ReadFile(s.Graphs.Path)
	if !bytes.Equal(after, raw) {
		t.Fatal("unreadable preferences overwritten")
	}
}
func TestGraphDeletionCoversQoSAndDestinationNAT(t *testing.T) {
	s := graphServer(t)
	p := smartFixture()
	p.Enabled = false
	raw, _ := json.Marshal(p)
	os.WriteFile(filepath.Join(s.Engine.Dir, "qos-smart.json"), raw, 0600)
	s.SmartQoSHistory = newSmartQoSHistory(filepath.Join(s.Engine.Dir, "qos-history.json"), false)
	s.attachGraphHistory(s.SmartQoSHistory.History, "qos", 0)
	id := smartSeriesID(p, &p.Rules[0])
	s.SmartQoSHistory.History.Data.Interfaces[id] = &trafficInterface{Periods: map[string][]trafficBucket{}}
	graphChange(t, s, "remove", graphRef{Kind: "qos", ID: id}, 200)
	if s.SmartQoSHistory.History.Data.Interfaces[id] != nil {
		t.Fatal("QoS graph remained")
	}
	s.Engine.Current = destinationNATFixture()
	s.DestinationTraffic = newDestinationTraffic(filepath.Join(s.Engine.Dir, "dnat-history.json"), false)
	s.attachGraphHistory(s.DestinationTraffic.History, "destination-nat", 0)
	did := destinationNATSeriesID(s.Engine.Current.DestinationNATRules[0])
	s.DestinationTraffic.History.Data.Interfaces[did] = &trafficInterface{Periods: map[string][]trafficBucket{}}
	graphChange(t, s, "remove", graphRef{Kind: "destination-nat", ID: did}, 200)
	if s.DestinationTraffic.History.Data.Interfaces[did] != nil {
		t.Fatal("DNAT graph remained")
	}
}

func TestGraphStartupCompletesInterruptedDeletion(t *testing.T) {
	s := graphServer(t)
	id := "eth0"
	s.TrafficHistory.Data.Interfaces[id] = &trafficInterface{FirstSeen: 1, LastSeen: 2, Periods: map[string][]trafficBucket{}}
	s.TrafficHistory.flush()
	prefs := s.Graphs.snapshot()
	prefs = cloneGraphPreferences(prefs)
	g := graphRef{Kind: "interfaces", ID: id, Name: id}
	prefs.Removed[g.key()] = g
	if err := saveTelemetryJSON(s.Graphs.Path, prefs); err != nil {
		t.Fatal(err)
	}
	s.Graphs = newGraphRegistry(s.Graphs.Path, false)
	s.TrafficHistory = newTrafficHistory(s.TrafficHistory.Path, false)
	s.attachGraphHistory(s.TrafficHistory, "interfaces", 0)
	if s.TrafficHistory.Data.Interfaces[id] != nil {
		t.Fatal("interrupted deletion resurrected history")
	}
	disk := newTrafficHistory(s.TrafficHistory.Path, false)
	if disk.Data.Interfaces[id] != nil {
		t.Fatal("startup deletion not durable")
	}
}
func TestGraphFailedHistoryWriteRestoresCollection(t *testing.T) {
	s := graphServer(t)
	s.TrafficHistory.Data.Interfaces["eth0"] = &trafficInterface{Periods: map[string][]trafficBucket{}}
	s.TrafficHistory.Path = filepath.Join(t.TempDir(), "missing", "history.json")
	graphChange(t, s, "remove", graphRef{Kind: "interfaces", ID: "eth0"}, 500)
	if !s.Graphs.allowed("interfaces", 0, "eth0") || s.TrafficHistory.Data.Interfaces["eth0"] == nil {
		t.Fatal("failed deletion changed existing graph")
	}
	if !newGraphRegistry(s.Graphs.Path, false).allowed("interfaces", 0, "eth0") {
		t.Fatal("failed deletion persisted a tombstone")
	}
}
func TestReviewGraphInventoryReadOnly(t *testing.T) {
	if os.Getenv("FIBER_REVIEW_GRAPHS") != "1" {
		t.Skip("explicit read-only live inventory review")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	s := &Server{Engine: &Engine{Dir: "/var/lib/natdeck", Current: c}, Graphs: newGraphRegistry(filepath.Join(t.TempDir(), "graphs.json"), true), TrafficHistory: newTrafficHistory("/var/lib/natdeck/traffic-history.json", true), ResourceHistory: newResourceHistory("/var/lib/natdeck/resource-history.json", true)}
	s.Metrics = collectHistoryMetrics(time.Now())
	rows := s.graphInventory()
	counts := map[string]int{}
	for _, g := range rows {
		if !validGraphRef(g.graphRef) {
			t.Fatal("invalid inventory reference", g.ID)
		}
		counts[g.Kind]++
	}
	if len(counts) != 5 {
		t.Fatal("missing graph category", counts)
	}
	t.Logf("Read-only graph inventory across all categories: %v; no history or settings changed", counts)
}

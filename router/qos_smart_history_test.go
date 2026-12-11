package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSmartTrafficRatesPersistenceAndReset(t *testing.T) {
	p := smartFixture()
	path := filepath.Join(t.TempDir(), "history.json")
	h := newSmartQoSHistory(path, false)
	at := time.Unix(1800000000, 0)
	c := []smartCounter{{Bytes: 1000000, Packets: 100, Generation: 1}, {Bytes: 20000, Packets: 20, Generation: 1}, {Bytes: 3000000, Packets: 300, Generation: 1}}
	h.record(at, p, p, c)
	if h.Rows[0].Ready {
		t.Fatal("first cumulative counter treated as rate")
	}
	c[0].Bytes += 5000000
	c[0].Packets += 100
	h.record(at.Add(5*time.Second), p, p, c)
	if h.Rows[0].DownloadMbps != 8 || h.Rows[0].PacketsPerSecond != 20 {
		t.Fatal(h.Rows)
	}
	id := h.Rows[0].ID
	h.close()
	restored := newSmartQoSHistory(path, false)
	v := restored.History.view(id, at.Add(10*time.Second)).(map[string]any)
	graphs := v["graphs"].([]trafficGraph)
	if len(graphs) != 4 || graphs[0].AvgIn != 8e6 || graphs[0].Coverage != 5 {
		t.Fatal(graphs)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	c[0].Generation = 2
	c[0].Bytes += 50000000
	h.record(at.Add(10*time.Second), p, p, c)
	if h.Rows[0].Ready {
		t.Fatal("counter rebuild spike fabricated")
	}
	h.record(at.Add(60*time.Second), p, p, c)
	if h.Rows[0].Ready {
		t.Fatal("long gap bridged")
	}
	p.Rules[0].Disabled = true
	h.record(at.Add(65*time.Second), p, p, c[1:])
	if h.Rows[0].Active || h.Rows[0].DownloadMbps != 0 {
		t.Fatal("disabled rule has traffic")
	}
	r := p.Rules[0]
	old := smartSeriesID(p, &r)
	r.Disabled = false
	r.Comment = "New note"
	if smartSeriesID(p, &r) != old {
		t.Fatal("toggle/comment broke history")
	}
	r.SourceStaticSubnets = []string{"192.0.2.0/24"}
	if smartSeriesID(p, &r) == old {
		t.Fatal("changed match mixed history")
	}
}
func TestSmartTrafficAuthAndReadOnlyAPI(t *testing.T) {
	h := newSmartQoSHistory(filepath.Join(t.TempDir(), "history.json"), true)
	s := &Server{Engine: &Engine{}, session: "ok", SmartQoSHistory: h}
	for _, test := range []struct {
		method, path string
		auth         bool
		want         int
	}{{"GET", "/api/qos/smart/traffic", false, 401}, {"POST", "/api/qos/smart/traffic", true, 405}, {"GET", "/api/qos/smart/traffic?rule=unknown", true, 404}, {"GET", "/api/qos/smart/traffic", true, 200}} {
		r := httptest.NewRequest(test.method, "http://localhost"+test.path, nil)
		if test.auth {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "ok"})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		if w.Code != test.want {
			t.Fatal(test, w.Code, w.Body.String())
		}
	}
}
func TestReviewSmartTrafficReadOnly(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_QOS_COUNTERS") != "1" {
		t.Skip("explicit read-only live counter review")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if json.Unmarshal(raw, &c) != nil {
		t.Fatal("config")
	}
	s := &Server{Engine: &Engine{Dir: "/var/lib/natdeck", Current: c}, SmartQoSHistory: newSmartQoSHistory(filepath.Join(t.TempDir(), "history.json"), true)}
	start := time.Now()
	s.sampleSmartTraffic(context.Background())
	elapsed := time.Since(start)
	time.Sleep(5 * time.Second)
	s.sampleSmartTraffic(context.Background())
	h := s.SmartQoSHistory
	if h.Error != "" || len(h.Rows) == 0 || !h.Normal.Ready {
		t.Fatal(h.Error, h.Rows)
	}
	fmt.Printf("Read-only sample cost: %s. First-rule matched download %.3f Mbps; normal %.3f Mbps. No queue, firewall, routing or flow changes.\n", elapsed, h.Rows[0].DownloadMbps, h.Normal.DownloadMbps)
}

func TestSmartTrafficArchiveBoundAndDuplicateRules(t *testing.T) {
	p := smartFixture()
	p.Rules = append(p.Rules, p.Rules[0])
	h := newSmartQoSHistory(filepath.Join(t.TempDir(), "history.json"), true)
	at := time.Unix(1800000000, 0)
	c := []smartCounter{{Generation: 1}, {Generation: 1}, {Generation: 1}, {Generation: 1}}
	h.record(at, p, p, c)
	if h.Rows[0].ID == h.Rows[2].ID {
		t.Fatal("duplicate rule identities merged")
	}
	for i := 0; i < 300; i++ {
		p.Rules[0].Name = fmt.Sprintf("Edited %d", i)
		h.record(at.Add(time.Duration(i+1)*5*time.Second), p, p, c)
	}
	if len(h.History.Data.Interfaces) > 192 {
		t.Fatal("archive unbounded", len(h.History.Data.Interfaces))
	}
	for _, row := range h.Rows {
		if h.History.Data.Interfaces[row.ID] == nil {
			t.Fatal("current rule history evicted")
		}
	}
}

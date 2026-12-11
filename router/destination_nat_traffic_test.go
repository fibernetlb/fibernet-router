package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDestinationTrafficRatesAndPersistence(t *testing.T) {
	c := destinationNATFixture()
	id := destinationNATSeriesID(c.DestinationNATRules[0])
	path := filepath.Join(t.TempDir(), "history.json")
	h := newDestinationTraffic(path, false)
	at := time.Unix(1800000000, 0)
	counters := map[string]destinationCounter{id + "_in": {Bytes: 100000, Packets: 100, Handle: 10}, id + "_out": {Bytes: 200000, Packets: 200, Handle: 11}, "unassigned_in": {Handle: 12}, "unassigned_out": {Handle: 13}}
	h.record(at, c, counters)
	if h.Rows[0].Ready {
		t.Fatal("invented initial rate")
	}
	next := func(in, out uint64) {
		x := counters[id+"_in"]
		x.Bytes += in
		x.Packets++
		counters[id+"_in"] = x
		y := counters[id+"_out"]
		y.Bytes += out
		y.Packets++
		counters[id+"_out"] = y
	}
	next(5000000, 10000000)
	h.record(at.Add(5*time.Second), c, counters)
	if !h.Rows[0].Ready || h.Rows[0].InMbps != 8 || h.Rows[0].OutMbps != 16 {
		t.Fatal(h.Rows)
	}
	h.close()
	restored := newDestinationTraffic(path, false)
	graphs := restored.History.view(id, at.Add(10*time.Second)).(map[string]any)["graphs"].([]trafficGraph)
	if len(graphs) != 4 || graphs[0].AvgIn != 8e6 || graphs[0].AvgOut != 16e6 {
		t.Fatal(graphs)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	x := counters[id+"_in"]
	x.Handle++
	x.Bytes += 100000000
	counters[id+"_in"] = x
	h.record(at.Add(10*time.Second), c, counters)
	if h.Rows[0].Ready {
		t.Fatal("counter recreation spike")
	}
	next(1000, 2000)
	h.record(at.Add(60*time.Second), c, counters)
	if h.Rows[0].Ready {
		t.Fatal("gap bridged")
	}
	c.DestinationNATRules[0].Disabled = true
	next(5000000, 10000000)
	h.record(at.Add(65*time.Second), c, counters)
	if !h.Rows[0].Disabled || h.Rows[0].InMbps != 8 {
		t.Fatal("disabled existing flow hidden", h.Rows)
	}
	c.DestinationNATRules[0].Comment = "note"
	if destinationNATSeriesID(c.DestinationNATRules[0]) != id {
		t.Fatal("toggle/comment reset ID")
	}
	c.DestinationNATRules[0].ToAddress = "192.0.2.3"
	if destinationNATSeriesID(c.DestinationNATRules[0]) == id {
		t.Fatal("changed translation mixed history")
	}
}
func TestDestinationTrafficAuthAndReadOnly(t *testing.T) {
	s := &Server{Engine: &Engine{}, session: "ok", DestinationTraffic: newDestinationTraffic(filepath.Join(t.TempDir(), "history.json"), true)}
	for _, v := range []struct {
		method, path string
		auth         bool
		want         int
	}{{"GET", "/api/destination-nat/traffic", false, 401}, {"POST", "/api/destination-nat/traffic", true, 405}, {"GET", "/api/destination-nat/traffic?rule=unknown", true, 404}, {"GET", "/api/destination-nat/traffic", true, 200}} {
		r := httptest.NewRequest(v.method, "http://localhost"+v.path, nil)
		if v.auth {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "ok"})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		if w.Code != v.want {
			t.Fatal(v, w.Code, w.Body.String())
		}
	}
}
func TestKernelDestinationTrafficTable(t *testing.T) {
	kernelEngine(t)
	c := destinationNATFixture()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ensureDestinationTraffic(ctx, c); err != nil {
		t.Fatal(err)
	}
	counters, err := readDestinationCounters(ctx)
	if err != nil || len(counters) != 4 {
		t.Fatal(counters, err)
	}
	if _, err := destinationNFT(ctx, "table ip labeltest { chain test { type filter hook output priority -150; policy accept; "+destinationNATLabelSet(c.DestinationNATRules[0])+"\n }\n}\n", "--check", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if err := ensureDestinationTraffic(ctx, Config{}); err != nil {
		t.Fatal(err)
	}
	counters, err = readDestinationCounters(ctx)
	if err != nil || len(counters) != 2 {
		t.Fatal(counters, err)
	}
	mustRun(t, cmd("nft", "delete", "table", "ip", destinationTrafficTable))
	mustRun(t, Command{Args: []string{"nft", "-f", "-"}, Input: "table ip " + destinationTrafficTable + " { counter foreign {}\n}\n"})
	if err := ensureDestinationTraffic(ctx, c); err == nil {
		t.Fatal("foreign table overwritten")
	}
}
func TestReviewDestinationTrafficRender(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_DNAT_TRAFFIC") != "1" {
		t.Skip("read-only render review")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	dir := os.Getenv("NATDECK_DNAT_RENDER_DIR")
	if dir == "" {
		t.Fatal("temporary output required")
	}
	if err = os.WriteFile(filepath.Join(dir, "dnat.nft"), []byte(destinationNATNFT(c)), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "traffic.nft"), []byte(destinationTrafficNFT(c)), 0600); err != nil {
		t.Fatal(err)
	}
	for _, r := range c.DestinationNATRules {
		if strings.Contains(destinationNATLabelSet(r), "ct mark") {
			t.Fatal("routing mark modified")
		}
	}
	t.Logf("Rendered %d current rules without modifying live networking", len(c.DestinationNATRules))
}

func TestKernelDestinationTrafficPackets(t *testing.T) {
	kernelEngine(t)
	c := destinationNATFixture()
	c.DestinationNATRules[0].Protocol = "udp"
	c.DestinationNATRules[0].AnyIngress = true
	c.DestinationNATRules[0].Ingress = nil
	c.DestinationNATRules[0].ToPort = 4444
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "dnat.nft"), []byte(destinationNATNFT(c)), 0600)
	os.WriteFile(filepath.Join(dir, "traffic.nft"), []byte(destinationTrafficNFT(c)), 0600)
	command := exec.Command("python3", "tests/dnat-traffic-packets.py", dir, destinationNATSeriesID(c.DestinationNATRules[0]))
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	t.Log(string(out))
}

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sourceTrafficFixture() Config {
	return Config{SourceNATRules: []SourceNATRule{{Name: "Client Internet", Sources: []string{"192.0.2.0/24"}, PublicIP: "203.0.113.10", Ingress: "lan", Egress: []string{"wan"}}}}
}
func TestSourceTrafficRatesIdentityAndPersistence(t *testing.T) {
	c := sourceTrafficFixture()
	id := sourceNATSeriesID(c.SourceNATRules[0])
	h := newSourceTraffic(filepath.Join(t.TempDir(), "history.json"), false)
	at := time.Unix(1800000000, 0)
	counters := map[string]sourceCounter{id + "_in": {Bytes: 100, Packets: 1, Handle: 10}, id + "_out": {Bytes: 200, Packets: 2, Handle: 11}, "unassigned_in": {Handle: 12}, "unassigned_out": {Handle: 13}}
	h.record(at, c, counters)
	if h.Rows[0].Ready {
		t.Fatal("invented baseline")
	}
	in, out := counters[id+"_in"], counters[id+"_out"]
	in.Bytes += 5000000
	in.Packets++
	out.Bytes += 10000000
	out.Packets++
	counters[id+"_in"] = in
	counters[id+"_out"] = out
	h.record(at.Add(5*time.Second), c, counters)
	if !h.Rows[0].Ready || h.Rows[0].InMbps != 8 || h.Rows[0].OutMbps != 16 {
		t.Fatal(h.Rows)
	}
	h.close()
	loaded := newSourceTraffic(h.History.Path, false)
	graphs := loaded.History.view(id, at.Add(10*time.Second)).(map[string]any)["graphs"].([]trafficGraph)
	if len(graphs) != 4 || graphs[0].AvgIn != 8e6 || graphs[0].AvgOut != 16e6 {
		t.Fatal("history not saved", graphs)
	}
	for _, change := range []func(*SourceNATRule){func(r *SourceNATRule) { r.Disabled = true }, func(r *SourceNATRule) { r.Comment = "note" }, func(r *SourceNATRule) { r.RoutingPriority = 42 }} {
		r := c.SourceNATRules[0]
		change(&r)
		if sourceNATSeriesID(r) != id {
			t.Fatal("state/order/comment reset graph")
		}
	}
	r := c.SourceNATRules[0]
	r.PublicIP = "203.0.113.11"
	if sourceNATSeriesID(r) == id {
		t.Fatal("different translation shared history")
	}
	in.Handle++
	in.Bytes += 100000000
	counters[id+"_in"] = in
	h.record(at.Add(10*time.Second), c, counters)
	if h.Rows[0].Ready {
		t.Fatal("counter recreation spike")
	}
}
func TestSourceTrafficLabelAndGraphIsolation(t *testing.T) {
	c := sourceTrafficFixture()
	text := sourceNATNFT(c)
	if !strings.Contains(text, "jump t_"+sourceNATSeriesID(c.SourceNATRules[0])) || !strings.Contains(text, "snat to 203.0.113.10") {
		t.Fatal("translation lost")
	}
	if !strings.Contains(text, "ct label & "+dnatLabelBits(0, 31)+" == "+dnatZeroLabel()) || !strings.Contains(text, "ct label set (ct label & "+dnatLabelBits(32, 127)+")") {
		t.Fatal("foreign/DNAT label protection missing")
	}
	if validateSourceTrafficCodes(c) != nil {
		t.Fatal("unique code rejected")
	}
	c.SourceNATRules = append(c.SourceNATRules, c.SourceNATRules[0])
	if validateSourceTrafficCodes(c) == nil {
		t.Fatal("code collision accepted")
	}
	s := graphServer(t)
	s.Engine.Current = sourceTrafficFixture()
	s.SourceTraffic = newSourceTraffic(filepath.Join(t.TempDir(), "source.json"), false)
	s.attachGraphHistory(s.SourceTraffic.History, "source-nat", 0)
	id := sourceNATSeriesID(s.Engine.Current.SourceNATRules[0])
	s.SourceTraffic.History.Data.Interfaces[id] = &trafficInterface{Periods: map[string][]trafficBucket{}}
	graphChange(t, s, "remove", graphRef{Kind: "source-nat", ID: id}, 200)
	if s.SourceTraffic.History.Data.Interfaces[id] != nil || s.Graphs.allowed("source-nat", 0, id) {
		t.Fatal("source graph deletion failed")
	}
	graphChange(t, s, "add", graphRef{Kind: "source-nat", ID: id}, 200)
}
func TestKernelSourceTrafficTableAndExport(t *testing.T) {
	kernelEngine(t)
	c := sourceTrafficFixture()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ensureSourceTraffic(ctx, c); err != nil {
		t.Fatal(err)
	}
	counters, err := readSourceCounters(ctx)
	if err != nil || len(counters) != 8 {
		t.Fatal(counters, err)
	}
	if _, err := sourceNFT(ctx, sourceNATNFT(c), "--check", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("FIBER_SNAT_EXPORT"); dir != "" {
		second := c.SourceNATRules[0]
		second.Name = "Lower specific rule"
		second.Sources = []string{"192.0.2.2/32"}
		second.PublicIP = "203.0.113.11"
		c.SourceNATRules = append(c.SourceNATRules, second)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"snat.nft": sourceNATNFT(c), "traffic.nft": sourceTrafficNFT(c), "dnat-traffic.nft": destinationTrafficNFT(destinationNATFixture())} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		match := sourceTrafficFixture()
		r := &match.SourceNATRules[0]
		r.Protocol = "tcp,udp"
		r.SourcePorts = "6000"
		r.DestinationPorts = "4444"
		r.Destinations = []string{"10.200.1.2/32"}
		r.PublicIP = "203.0.113.8/29"
		os.WriteFile(filepath.Join(dir, "match-traffic.nft"), []byte(sourceTrafficNFT(match)), 0600)
		raw, _ := json.Marshal(map[string]string{"matchId": sourceNATSeriesID(match.SourceNATRules[0]), "id": sourceNATSeriesID(c.SourceNATRules[0]), "secondId": sourceNATSeriesID(second), "dnatId": destinationNATSeriesID(destinationNATFixture().DestinationNATRules[0]), "dnatLabel": destinationNATLabelSet(destinationNATFixture().DestinationNATRules[0])})
		os.WriteFile(filepath.Join(dir, "ids.json"), raw, 0600)
	}
}

func TestSourceTrafficAuthAndOffloadSafety(t *testing.T) {
	s := &Server{Engine: &Engine{Run: func(Command) (string, error) { t.Fatal("unexpected native network command"); return "", nil }}, session: "ok", SourceTraffic: newSourceTraffic(filepath.Join(t.TempDir(), "history.json"), true)}
	for _, row := range []struct {
		method, path string
		auth         bool
		want         int
	}{{"GET", "/api/source-nat/traffic", false, 401}, {"POST", "/api/source-nat/traffic", true, 405}, {"GET", "/api/source-nat/traffic?rule=unknown", true, 404}, {"GET", "/api/source-nat/traffic", true, 200}} {
		r := httptest.NewRequest(row.method, "http://localhost"+row.path, nil)
		if row.auth {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "ok"})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		if w.Code != row.want {
			t.Fatal(row, w.Code, w.Body.String())
		}
	}
	s.Engine.Current.NAT.FlowOffload = true
	s.sampleSourceTraffic(context.Background())
	if !strings.Contains(s.SourceTraffic.Error, "flow offload") {
		t.Fatal("offloaded packets misreported as complete traffic")
	}
}

func TestSourceTrafficIdentityUsesSavedSelectors(t *testing.T) {
	c := sourceTrafficFixture()
	c.AddressLists = []AddressList{{Name: "Real", Subnets: []string{"203.0.113.0/24"}}, {Name: "Clients", Subnets: []string{"192.0.2.0/24"}}}
	r := &c.SourceNATRules[0]
	r.Sources = []string{"0.0.0.0/0"}
	r.SourceExcludedAddressLists = []string{"Real"}
	expected := sourceNATSeriesID(*r)
	text := sourceNATNFT(c)
	if !strings.Contains(text, "jump t_"+expected+" comment") || !strings.Contains(text, "FIBER SNAT traffic "+expected) {
		t.Fatal("resolved exclusions changed counter owner", text)
	}
	r.SourceAddressLists = []string{"Clients"}
	expected = sourceNATSeriesID(*r)
	text = sourceNATNFT(c)
	if !strings.Contains(text, "jump t_"+expected+" comment") {
		t.Fatal("resolved source list changed counter owner")
	}
	r.SourceAddressLists = nil
	r.SourceASNs = []uint32{13335}
	r.SourceASNPrefixes = []string{"1.1.1.0/24"}
	r.Sources = append([]string{}, r.SourceASNPrefixes...)
	expected = sourceNATSeriesID(*r)
	r.SourceASNPrefixes = []string{"1.0.0.0/24"}
	r.Sources = append([]string{}, r.SourceASNPrefixes...)
	if sourceNATSeriesID(*r) != expected {
		t.Fatal("ASN refresh reset history")
	}
	r.SourceASNs = nil
	r.SourceASNPrefixes = nil
	r.Sources = []string{"192.0.2.0/24"}
	r.DestinationASNs = []uint32{15169}
	r.DestinationASNPrefixes = []string{"8.8.8.0/24"}
	r.Destinations = append([]string{}, r.DestinationASNPrefixes...)
	expected = sourceNATSeriesID(*r)
	r.DestinationASNPrefixes = []string{"8.8.4.0/24"}
	r.Destinations = append([]string{}, r.DestinationASNPrefixes...)
	if sourceNATSeriesID(*r) != expected {
		t.Fatal("destination ASN refresh reset history")
	}
}
func TestReviewSourceTrafficLabelAlignment(t *testing.T) {
	if os.Getenv("FIBER_REVIEW_SNAT") != "1" {
		t.Skip("read-only production selector review")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	text := sourceNATNFT(c)
	count := 0
	for _, r := range c.SourceNATRules {
		id := sourceNATSeriesID(r)
		marker := "FIBER SNAT traffic " + id
		if strings.Contains(text, marker) {
			if !strings.Contains(text, "jump t_"+id+" comment") || !strings.Contains(text, "chain t_"+id+" {") {
				t.Fatal("native metadata and graph counter identity differ", r.Name)
			}
			count++
		}
	}
	if count == 0 {
		t.Fatal("no active production rules reviewed")
	}
	t.Logf("Verified saved selector identities for %d active production rules; no settings changed", count)
}

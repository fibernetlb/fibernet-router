package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSourceRecoveryRatesAndRevision(t *testing.T) {
	c := sourceTrafficFixture()
	id := sourceNATSeriesID(c.SourceNATRules[0])
	h := newSourceTraffic(filepath.Join(t.TempDir(), "history.json"), true)
	counters := map[string]sourceCounter{id + "_in": {Handle: 1}, id + "_out": {Handle: 2}, id + "_legacy_in": {Handle: 3}, id + "_legacy_out": {Handle: 4}, "unassigned_in": {Handle: 5}, "unassigned_out": {Handle: 6}}
	at := time.Unix(1800000000, 0)
	h.record(at, c, counters)
	for name, n := range map[string]uint64{id + "_in": 10000000, id + "_out": 5000000, id + "_legacy_in": 2500000, id + "_legacy_out": 1250000} {
		v := counters[name]
		v.Bytes = n
		counters[name] = v
	}
	counters["recovery_connections"] = sourceCounter{Packets: 17}
	h.record(at.Add(2500*time.Millisecond), c, counters)
	row := h.Rows[0]
	if !row.Ready || row.InMbps != 32 || row.OutMbps != 16 || row.RecoveredInMbps != 8 || row.RecoveredOutMbps != 4 || h.SampleSeconds != 2.5 || h.RecoveredConnections != 17 {
		t.Fatal(row, h.SampleSeconds, h.RecoveredConnections)
	}
	// Recovered bytes are already included in totals, not added a second time.
	if row.InBytes != 10000000 || row.OutBytes != 5000000 {
		t.Fatal("recovery double counted", row)
	}
	r := &c.SourceNATRules[0]
	r.DestinationASNs = []uint32{13335}
	r.DestinationASNPrefixes = []string{"1.1.1.0/24"}
	r.Destinations = r.DestinationASNPrefixes
	id = sourceNATSeriesID(*r)
	rev := sourceTrafficRevision(c)
	r.DestinationASNPrefixes = []string{"1.0.0.0/24"}
	r.Destinations = r.DestinationASNPrefixes
	if sourceNATSeriesID(*r) != id || sourceTrafficRevision(c) == rev {
		t.Fatal("ASN update failed to refresh classifier with stable history")
	}
	text := sourceTrafficNFT(c)
	if strings.Contains(text, "hook prerouting") || strings.Contains(text, "ct mark set") || strings.Contains(text, "snat to") || strings.Contains(text, "dnat to") {
		t.Fatal("accounting modifies forwarding", text)
	}
	if !strings.Contains(text, "== "+dnatZeroLabel()) && !strings.Contains(text, "elements = { "+dnatZeroLabel()) {
		t.Fatal("must recover only empty lower slots")
	}
}
func TestReviewSourceRecoveryProductionCheck(t *testing.T) {
	if os.Getenv("FIBER_REVIEW_SNAT") != "1" {
		t.Skip("read-only production review")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if err = validateSourceTrafficCodes(c); err != nil {
		t.Fatal(err)
	}
	text := "delete table ip " + sourceTrafficTable + "\n" + sourceTrafficNFT(c)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err = sourceNFT(ctx, text, "--check", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	t.Logf("Production classifier %d bytes validates; live table left unchanged", len(text))
}

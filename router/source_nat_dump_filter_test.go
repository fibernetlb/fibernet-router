package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestNATCleanupDumpFilterUsesOnlyDecoderGuards(t *testing.T) {
	a, err := natAttrs(natCleanupDumpFilter())
	if err != nil || len(a) != 2 || len(a[3]) != 4 || binary.BigEndian.Uint32(a[3]) != 16 || len(a[18]) != 2 || binary.BigEndian.Uint16(a[18]) != 0 {
		t.Fatal("incorrect source NAT/default-zone filter", a, err)
	}
}
func TestReviewFilteredNATDumpReadOnly(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_FILTERED_NAT_DUMP") != "1" {
		t.Skip("explicit read-only snapshot review")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	socket, err := openNATConntrack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.close()
	start := time.Now()
	flows, err := socket.dump()
	count, _ := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	report := map[string]any{"readOnly": true, "connectionsDeleted": 0, "conntrackCount": string(count), "filteredEligibleConnections": len(flows), "dumpSeconds": time.Since(start).Seconds(), "completed": err == nil, "scanLimit": 500000, "maximumResets": 5000}
	if err != nil {
		report["error"] = err.Error()
	}
	raw, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(raw))
	os.WriteFile("/var/tmp/filtered-nat-dump-review.public.json", raw, 0600)
	if err != nil {
		t.Fatal(err)
	}
}

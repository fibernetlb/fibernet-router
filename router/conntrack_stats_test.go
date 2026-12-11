package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestConntrackCounterDecoder(t *testing.T) {
	raw := make([]byte, 4)
	for _, id := range []uint16{9, 10, 11, 15} {
		value := make([]byte, 4)
		binary.BigEndian.PutUint32(value, uint32(id*100))
		raw = append(raw, natAttr(id, value)...)
	}
	c, err := decodeConntrackCounters(raw)
	if err != nil || c.Drops != 1000 || c.InsertFailed != 900 || c.EarlyDrops != 1100 || c.ChainTooLong != 1500 {
		t.Fatal(c, err)
	}
	if _, err = decodeConntrackCounters(raw[:len(raw)-1]); err == nil {
		t.Fatal("truncated counters accepted")
	}
}
func TestReviewConntrackCountersReadOnly(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_CONNTRACK_COUNTERS") != "1" {
		t.Skip("explicit read-only review")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	c, err := readConntrackCounters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("Read-only aggregate counters: %+v in %s; no flows enumerated or deleted\n", c, time.Since(start))
}

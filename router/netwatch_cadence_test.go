package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestNetwatchOneSecondValidationAndFiveConsecutive(t *testing.T) {
	c := netwatchFixture()
	c.Interval = 1
	c.Timeout = 1
	c.Failures = 5
	c.Recoveries = 5
	if err := validateNetwatch([]netwatchConfig{c}); err != nil {
		t.Fatal(err)
	}
	bad := c
	bad.Timeout = 2
	if validateNetwatch([]netwatchConfig{bad}) == nil {
		t.Fatal("timeout longer than cadence accepted")
	}
	m := newNetwatchManager(filepath.Join(t.TempDir(), "monitors.json"), true)
	defer m.close()
	w := &netwatchWorker{Config: c, Cancel: func() {}}
	m.Workers[c.ID] = w
	up := true
	calls := []string{}
	m.probe = func(context.Context, netwatchConfig) (bool, float64, string) { return up, 1, "" }
	m.script = func(_ context.Context, _ netwatchConfig, state string) (int, string) {
		calls = append(calls, state)
		return 0, "ok"
	}
	sample := func(value bool, count int) {
		up = value
		for i := 0; i < count; i++ {
			m.tick(context.Background(), w)
		}
	}
	sample(true, 4)
	if len(calls) != 0 {
		t.Fatal("action before five initial replies")
	}
	sample(false, 1)
	sample(true, 4)
	if len(calls) != 0 {
		t.Fatal("mixed replies counted as consecutive")
	}
	sample(true, 1)
	if len(calls) != 1 || calls[0] != "up" {
		t.Fatal("fifth initial reply did not enable", calls)
	}
	sample(false, 4)
	if len(calls) != 1 {
		t.Fatal("action before five timeouts")
	}
	sample(true, 1)
	sample(false, 4)
	if len(calls) != 1 {
		t.Fatal("mixed timeouts counted as consecutive")
	}
	sample(false, 1)
	if len(calls) != 2 || calls[1] != "down" {
		t.Fatal("fifth timeout did not disable", calls)
	}
	sample(true, 4)
	if len(calls) != 2 {
		t.Fatal("early recovery")
	}
	sample(true, 1)
	if len(calls) != 3 || calls[2] != "up" {
		t.Fatal("fifth recovery reply did not enable", calls)
	}
	sample(true, 10)
	if len(calls) != 3 {
		t.Fatal("steady-state script repeated")
	}
}

func TestNetwatchCadenceContinuesDuringSlowAction(t *testing.T) {
	m := newNetwatchManager(filepath.Join(t.TempDir(), "monitors.json"), true)
	c := netwatchFixture()
	c.Interval = 1
	c.Timeout = 1
	c.Recoveries = 1
	ctx, cancel := context.WithCancel(context.Background())
	w := &netwatchWorker{Config: c, Cancel: cancel}
	m.Workers[c.ID] = w
	probes := make(chan time.Time, 8)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	done := make(chan struct{})
	m.probe = func(context.Context, netwatchConfig) (bool, float64, string) {
		probes <- time.Now()
		time.Sleep(150 * time.Millisecond)
		return true, 1, ""
	}
	m.script = func(ctx context.Context, _ netwatchConfig, _ string) (int, string) {
		started <- struct{}{}
		select {
		case <-ctx.Done():
		case <-release:
		}
		return 0, "ok"
	}
	go func() { defer close(done); m.loop(ctx, w) }()
	defer func() { cancel(); close(release); <-done; m.close() }()
	times := []time.Time{}
	deadline := time.After(5 * time.Second)
	for len(times) < 4 {
		select {
		case at := <-probes:
			times = append(times, at)
		case <-deadline:
			t.Fatal("slow script blocked continuous probes")
		}
	}
	select {
	case <-started:
	default:
		t.Fatal("action never started")
	}
	for i := 1; i < len(times); i++ {
		gap := times[i].Sub(times[i-1])
		if gap < 850*time.Millisecond || gap > 1150*time.Millisecond {
			t.Fatal("probe duration added to one-second cadence", gap)
		}
	}
	m.mu.Lock()
	running := w.Status.RunningScript
	m.mu.Unlock()
	if !running {
		t.Fatal("probe test did not overlap a running action")
	}
}

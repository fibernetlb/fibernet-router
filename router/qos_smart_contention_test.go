package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func contentionServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	p := defaultSmartQoS()
	p.Enabled = false
	raw, _ := json.Marshal(p)
	if err := os.WriteFile(filepath.Join(dir, "qos-smart.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return &Server{Engine: &Engine{Dir: dir}, SmartQoSHistory: newSmartQoSHistory(filepath.Join(dir, "history.json"), true)}
}
func TestSmartTrafficRetriesBriefCollectorContention(t *testing.T) {
	s := contentionServer(t)
	s.Engine.mu.Lock()
	done := make(chan struct{})
	go func() { s.sampleSmartTraffic(context.Background()); close(done) }()
	time.Sleep(30 * time.Millisecond)
	s.Engine.mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sample did not recover from short contention")
	}
	if s.SmartQoSHistory.At.IsZero() || s.SmartQoSHistory.Error != "" {
		t.Fatal("sample skipped instead of retrying", s.SmartQoSHistory.Error)
	}
}
func TestSmartTrafficQueuesThroughLongContention(t *testing.T) {
	s := contentionServer(t)
	s.Engine.mu.Lock()
	done := make(chan struct{})
	go func() { s.sampleSmartTraffic(context.Background()); close(done) }()
	select {
	case <-done:
		s.Engine.mu.Unlock()
		t.Fatal("collector skipped a contended tick")
	case <-time.After(600 * time.Millisecond):
	}
	s.Engine.mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("collector did not acquire the next released lock")
	}
	if s.SmartQoSHistory.At.IsZero() || s.SmartQoSHistory.Error != "" {
		t.Fatal("collector failed to recover after long contention")
	}
}
func TestTelemetryQueuedCancellationReleasesMutex(t *testing.T) {
	s := contentionServer(t)
	s.Engine.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { done <- lockTelemetry(ctx, &s.Engine.mu) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case got := <-done:
		if got {
			t.Fatal("cancelled waiter took lock")
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("cancellation blocked")
	}
	s.Engine.mu.Unlock()
	deadline := time.Now().Add(time.Second)
	for !s.Engine.mu.TryLock() {
		if time.Now().After(deadline) {
			t.Fatal("cancelled waiter leaked mutex ownership")
		}
		time.Sleep(time.Millisecond)
	}
	s.Engine.mu.Unlock()
}
func TestTelemetryBothCollectorsMakeProgress(t *testing.T) {
	s := contentionServer(t)
	s.Engine.mu.Lock()
	done := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func(id int) {
			if !lockTelemetry(context.Background(), &s.Engine.mu) {
				return
			}
			time.Sleep(5 * time.Millisecond)
			s.Engine.mu.Unlock()
			done <- id
		}(i)
	}
	time.Sleep(20 * time.Millisecond)
	s.Engine.mu.Unlock()
	seen := map[int]bool{}
	for len(seen) < 2 {
		select {
		case id := <-done:
			seen[id] = true
		case <-time.After(time.Second):
			t.Fatal("one collector starved")
		}
	}
}
func TestSmartTrafficContentionCancellation(t *testing.T) {
	s := contentionServer(t)
	s.Engine.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	s.sampleSmartTraffic(ctx)
	elapsed := time.Since(start)
	s.Engine.mu.Unlock()
	if elapsed > 100*time.Millisecond {
		t.Fatal("cancelled sampling waited", elapsed)
	}
	if !s.SmartQoSHistory.At.IsZero() {
		t.Fatal("cancelled sample invented traffic")
	}
}

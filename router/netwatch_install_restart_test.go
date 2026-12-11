package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInstallResumePreservesTransitions(t *testing.T) {
	c := netwatchConfig{ID: "one", RunInitial: true, Failures: 2, Recoveries: 2}
	checkpoint := netwatchResume{Created: time.Now().Unix()}
	checkpoint.Monitors = append(checkpoint.Monitors, struct {
		Config netwatchConfig `json:"config"`
		State  string         `json:"state"`
	}{c, "up"})
	file := filepath.Join(t.TempDir(), "resume.json")
	save := func() {
		raw, _ := json.Marshal(checkpoint)
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save()
	states, err := readNetwatchResume(file, []netwatchConfig{c})
	if err != nil || states[c.ID] != "up" {
		t.Fatal(states, err)
	}
	tracker := netwatchTracker{State: states[c.ID]}
	for i := 0; i < 3; i++ {
		event, _, _ := tracker.observe(true, c)
		if event != "" {
			t.Fatal("restart replayed Up", event)
		}
	}
	tracker.observe(false, c)
	event, initial, _ := tracker.observe(false, c)
	if event != "down" || initial {
		t.Fatal("real failover suppressed", event, initial)
	}
	changed := c
	changed.Target = "192.0.2.1"
	if _, err = readNetwatchResume(file, []netwatchConfig{changed}); err == nil {
		t.Fatal("changed config accepted")
	}
	checkpoint.Created = time.Now().Unix() - 121
	save()
	if _, err = readNetwatchResume(file, []netwatchConfig{c}); err == nil {
		t.Fatal("stale checkpoint accepted")
	}
}
func TestInstallResumeConsumedBeforeLaterEdits(t *testing.T) {
	c := netwatchConfig{ID: "one", Name: "One", Interval: 1}
	m := &netwatchManager{Configs: []netwatchConfig{c}, Workers: map[string]*netwatchWorker{}, installStartup: map[string]string{"one": "up"}, slots: make(chan struct{}, 1), scriptSlots: make(chan struct{}, 1)}
	m.probe = func(ctx context.Context, _ netwatchConfig) (bool, float64, string) {
		<-ctx.Done()
		return false, 0, "cancelled"
	}
	m.script = func(context.Context, netwatchConfig, string) (int, string) { return 0, "" }
	m.mu.Lock()
	m.reconcileLocked()
	state := m.Workers["one"].Tracker.State
	m.Configs[0].Name = "Changed"
	m.reconcileLocked()
	next := m.Workers["one"].Tracker.State
	m.mu.Unlock()
	m.close()
	if state != "up" || next != "" {
		t.Fatal("resume was not limited to existing startup workers", state, next)
	}
}

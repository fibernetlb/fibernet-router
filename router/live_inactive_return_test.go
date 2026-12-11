package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLiveInactiveReturnRemovalReadOnly(t *testing.T) {
	path := os.Getenv("NATDECK_LIVE_RETURN_REMOVAL")
	if path == "" {
		t.Skip("explicit read-only audit")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if json.Unmarshal(raw, &c) != nil {
		t.Fatal("invalid saved config")
	}
	next := copyVRFConfig(c)
	next.Routes = nil
	removed := 0
	for _, r := range c.Routes {
		if r.Destination == "192.168.0.0/16" && r.Interface == "enp130s0f1.11" && r.VRF == "" {
			removed++
		} else {
			next.Routes = append(next.Routes, r)
		}
	}
	if removed != 1 {
		t.Fatal("unexpected route inventory")
	}
	e := &Engine{Dir: filepath.Dir(path), Current: c, Run: execute, ManageFRR: true}
	p, err := e.plan(next)
	if err != nil {
		t.Fatal(err)
	}
	if inactiveReturnPolicies(next)["FIber net lb LanCache"] == "" {
		t.Fatal("missing inactive status")
	}
	for _, r := range next.SourceNATRules {
		if r.Name == "FIber net lb LanCache" && r.Disabled {
			t.Fatal("saved enabled switch changed")
		}
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(raw) {
		t.Fatal("read-only audit mutated saved config")
	}
	t.Log("Read-only removal plan passed; no replacement route or runtime command executed")
	for _, s := range p.Steps {
		t.Log(s.Description)
	}
}

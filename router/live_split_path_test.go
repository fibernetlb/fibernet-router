package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestLiveSplitPathPlanReadOnly(t *testing.T) {
	path := os.Getenv("NATDECK_SPLIT_PATH_DRAFT")
	if path == "" {
		t.Skip("explicit live read-only audit")
	}
	before, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c, next Config
	if json.Unmarshal(before, &c) != nil || json.Unmarshal(raw, &next) != nil {
		t.Fatal("invalid config")
	}
	e := &Engine{Dir: "/var/lib/natdeck", Current: c, Run: execute, ManageFRR: true}
	p, err := e.plan(next)
	if err != nil {
		t.Fatal(err)
	}
	selectors := 0
	for _, s := range p.Steps {
		if s.Do.Args != nil && len(s.Do.Args) > 6 && s.Do.Args[0] == "ip" && s.Do.Args[2] == "rule" {
			for _, a := range s.Do.Args {
				if a == "815" {
					selectors++
				}
			}
		}
		t.Log(s.Description)
	}
	if selectors != 2 {
		t.Fatal("missing two strict selectors", selectors)
	}
	after, _ := os.ReadFile("/var/lib/natdeck/config.json")
	if string(after) != string(before) {
		t.Fatal("read-only plan changed production")
	}
}

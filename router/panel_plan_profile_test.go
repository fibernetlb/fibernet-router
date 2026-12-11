package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestProfileProductionPlanReadOnly(t *testing.T) {
	if os.Getenv("FIBER_PROFILE_PLAN") != "1" {
		t.Skip("read-only profiling opt-in")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	type commandTiming struct {
		Args         string  `json:"args"`
		Calls        int     `json:"calls"`
		Milliseconds float64 `json:"milliseconds"`
		Bytes        int     `json:"bytes"`
	}
	rows := map[string]*commandTiming{}
	e := &Engine{Dir: t.TempDir(), Current: c, ManageFRR: true}
	e.Run = func(command Command) (string, error) {
		args := strings.Join(command.Args, " ")
		safe := false
		if len(command.Args) > 0 {
			switch command.Args[0] {
			case "ip":
				safe = strings.Contains(" "+args+" ", " show ") || strings.Contains(" "+args+" ", " get ")
			case "nft":
				safe = strings.Contains(" "+args+" ", " list ") || strings.Contains(args, "--check")
			case "vtysh":
				safe = strings.Contains(args, "-c show ")
			case "sysctl":
				safe = len(command.Args) > 1 && command.Args[1] == "-n"
			}
		}
		if !safe {
			t.Fatalf("Rejected non-read-only profiling command: %s", args)
		}
		start := time.Now()
		out, err := execute(command)
		row := rows[args]
		if row == nil {
			row = &commandTiming{Args: args}
			rows[args] = row
		}
		row.Calls++
		row.Milliseconds += float64(time.Since(start).Microseconds()) / 1000
		row.Bytes += len(out)
		return out, err
	}
	start := time.Now()
	p, err := e.plan(c)
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start).Seconds()
	list := []*commandTiming{}
	for _, v := range rows {
		list = append(list, v)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Milliseconds > list[j].Milliseconds })
	report := map[string]any{"seconds": elapsed, "steps": len(p.Steps), "commands": list}
	result, _ := json.MarshalIndent(report, "", "  ")
	os.WriteFile(filepath.Join("/var/tmp", "panel-plan-profile.public.json"), result, 0644)
	t.Logf("Read-only plan %.3fs, %d unique commands", elapsed, len(rows))
}

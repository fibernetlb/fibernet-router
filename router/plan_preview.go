package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
)

// A preview is advisory and never applies its generated commands. Work from an
// isolated configuration snapshot so status and telemetry remain responsive.
// Apply always recompiles and revalidates under Engine.mu before any mutation.
func (e *Engine) previewPlan(ctx context.Context, c Config, revision string) (Plan, error) {
	e.mu.Lock()
	diskRevision := configurationDiskRevision(e.Dir)
	if revision != "" && strings.Trim(revision, "\"") != diskRevision {
		e.mu.Unlock()
		return Plan{}, errConfigurationRevision
	}
	raw, err := json.Marshal(e.Current)
	pending := e.Pending
	view := &Engine{Dir: e.Dir, Run: e.Run, ManageFRR: e.ManageFRR}
	e.mu.Unlock()
	if err != nil {
		return Plan{}, err
	}
	if err = json.Unmarshal(raw, &view.Current); err != nil {
		return Plan{}, err
	}
	if err = ctx.Err(); err != nil {
		return Plan{}, err
	}
	p, planErr := view.plan(c)
	if err = ctx.Err(); err != nil {
		return Plan{}, err
	}
	e.mu.Lock()
	currentRaw, _ := json.Marshal(e.Current)
	changed := diskRevision != configurationDiskRevision(e.Dir) || pending != e.Pending || !bytes.Equal(raw, currentRaw)
	e.mu.Unlock()
	if changed {
		return Plan{}, errConfigurationRevision
	}
	return p, planErr
}

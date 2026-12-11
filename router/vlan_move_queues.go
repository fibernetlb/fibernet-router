package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Queue configuration is journaled with the network snapshot. Counters, queued
// packets and CAKE's transient flow state cannot survive interface recreation.
type VLANMoveQueues struct {
	Profiles []SmartQoSConfig `json:"profiles"`
}

func (e *Engine) captureVLANMoveQueues(name string) (*VLANMoveQueues, error) {
	s := &Server{Engine: e}
	rows, err := s.allSmartProfiles()
	if err != nil {
		return nil, err
	}
	q := &VLANMoveQueues{Profiles: []SmartQoSConfig{}}
	for _, p := range rows {
		if p.Enabled && p.Client == name {
			q.Profiles = append(q.Profiles, p)
		}
	}
	op := VLANMoveOperation{State: VLANMoveState{VLAN: VLAN{Name: name}}, Queues: q}
	if err = op.checkQueues(e.Run, false); err != nil {
		return nil, err
	}
	return q, nil
}

func (op VLANMoveOperation) checkQueues(run vlanMoveRunner, partial bool) error {
	if op.Queues == nil {
		return nil
	} // Old durable parent-move journals remain readable.
	name := op.State.VLAN.Name
	allowed := map[string]string{}
	parents := map[string]string{}
	classes := map[string]bool{}
	filters := map[string]bool{}
	for _, p := range op.Queues.Profiles {
		major := smartProfileMajor(p)
		handle := fmt.Sprintf("%x:", major)
		allowed[handle] = "prio"
		parents[handle] = smartProfileClass(p)
		classes[smartProfileClass(p)] = true
		for i := 1; i <= 8; i++ {
			h := fmt.Sprintf("%x:", major+i)
			allowed[h] = "cake"
			parents[h] = fmt.Sprintf("%x:%d", major, i)
		}
		for i := 0; i < 2; i++ {
			prefix := fmt.Sprintf("filter protocol all pref %d basic chain 0", smartProfilePref(p)+i)
			filters[prefix] = true
			filters[fmt.Sprintf("%s handle 0x%d flowid %s", prefix, i+1, smartProfileClass(p))] = true
		}
		filters[fmt.Sprintf("meta(priority mask 0xffff0000 eq %d)", uint32(major)<<16)] = true
		filters[fmt.Sprintf("meta(priority eq %d)", uint32(major)<<16|uint32(smartNormalPriority(p)+1))] = true
	}
	if len(op.Queues.Profiles) > 0 {
		allowed[qosHandle] = "htb"
	}
	out, err := run(cmd("tc", "-j", "qdisc", "show", "dev", name))
	if err != nil {
		return err
	}
	var qs []struct {
		Kind   string `json:"kind"`
		Handle string `json:"handle"`
		Parent string `json:"parent"`
		Root   bool   `json:"root"`
	}
	if err = json.Unmarshal([]byte(out), &qs); err != nil {
		return errors.New("cannot inspect VLAN queues")
	}
	seen := map[string]bool{}
	for _, q := range qs {
		if q.Kind == "noqueue" && q.Handle == "0:" && q.Root {
			continue
		}
		if allowed[q.Handle] != q.Kind || q.Handle == qosHandle && !q.Root || q.Handle != qosHandle && q.Parent != parents[q.Handle] {
			return errors.New("VLAN has unmanaged queues; preserve them through console maintenance")
		}
		seen[q.Handle] = true
		// Smart QoS classifies at the HTB root only. Preserve no unknown child filter.
		if q.Kind == "prio" {
			child, e := run(cmd("tc", "filter", "show", "dev", name, "parent", q.Handle))
			if e != nil {
				return e
			}
			if strings.TrimSpace(child) != "" {
				return errors.New("VLAN has unmanaged child queue filters")
			}
		}
	}
	if !partial && len(seen) != len(allowed) {
		return errors.New("VLAN QoS queues differ from saved profiles; reconcile QoS before changing VLAN identity")
	}
	out, err = run(cmd("tc", "class", "show", "dev", name, "parent", qosHandle))
	if err != nil {
		return err
	}
	foundClasses := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 3 || f[0] != "class" || f[1] != "htb" || !classes[f[2]] {
			return errors.New("VLAN has unmanaged bandwidth classes")
		}
		foundClasses[f[2]] = true
	}
	if !partial && len(foundClasses) != len(classes) {
		return errors.New("VLAN QoS bandwidth classes are incomplete")
	}
	out, err = run(cmd("tc", "filter", "show", "dev", name, "parent", qosHandle))
	if err != nil {
		return err
	}
	foundFilters := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			continue
		}
		if !filters[line] {
			return errors.New("VLAN has unmanaged queue filters")
		}
		foundFilters[line] = true
	}
	if !partial && len(foundFilters) != len(filters) {
		return errors.New("VLAN QoS classifiers are incomplete")
	}
	return nil
}

func (op VLANMoveOperation) restoreQueues(run vlanMoveRunner) error {
	if op.Queues == nil || len(op.Queues.Profiles) == 0 {
		return nil
	}
	// Only create a missing root; never delete a shared live root.
	out, err := run(cmd("tc", "-j", "qdisc", "show", "dev", op.State.VLAN.Name))
	if err != nil {
		return err
	}
	var qs []qosQueue
	if json.Unmarshal([]byte(out), &qs) != nil {
		return errors.New("cannot inspect restored VLAN queues")
	}
	root := false
	for _, q := range qs {
		if q.Root && q.Kind == "htb" && q.Handle == qosHandle {
			root = true
		}
	}
	if !root {
		if _, err = run(cmd("tc", "qdisc", "add", "dev", op.State.VLAN.Name, "root", "handle", qosHandle, "htb", "default", "0", "direct_qlen", "1000")); err != nil {
			return err
		}
	}
	for _, p := range op.Queues.Profiles {
		for _, c := range smartCommands(p) {
			if _, err = run(c); err != nil {
				return err
			}
		}
	}
	return op.checkQueues(run, false)
}

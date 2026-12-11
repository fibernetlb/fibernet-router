package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func retagConfig(c Config) Config { c = copyVRFConfig(c); c.VLANs[0].ID = 77; return c }
func assertVLANID(t *testing.T, id int) {
	t.Helper()
	links, err := readMoveLinks(execute)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name == "eth0.10" {
			if l.Info.Data.ID != id {
				t.Fatal("wrong tag", l.Info.Data.ID, id)
			}
			return
		}
	}
	t.Fatal("stable interface missing")
}
func setupRetagQoS(t *testing.T, e *Engine) *VLANMoveQueues {
	t.Helper()
	p := defaultSmartQoS()
	p.Provider = "eth0"
	p.Client = "eth0.10"
	p.WireOSReturns = nil
	p.Enabled = true
	if err := e.save("qos-smart.json", p); err != nil {
		t.Fatal(err)
	}
	q := &VLANMoveQueues{Profiles: []SmartQoSConfig{p}}
	op := VLANMoveOperation{State: VLANMoveState{VLAN: VLAN{Name: "eth0.10"}}, Queues: q}
	if err := op.restoreQueues(execute); err != nil {
		t.Fatal(err)
	}
	return q
}
func TestKernelVLANIDPreservesSettingsAndRollback(t *testing.T) {
	e, c := vlanMoveFixture(t)
	setupRetagQoS(t, e)
	before := mustRun(t, cmd("nft", "-s", "list", "table", "ip", sourceNATTable))
	rules := mustRun(t, cmd("ip", "-j", "rule", "show"))
	next := retagConfig(c)
	plan, err := e.apply(next)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) != 1 || plan.Steps[0].Do.VLANMove == nil {
		t.Fatal("ID change used delete/add path", plan)
	}
	assertVLANID(t, 77)
	assertMovedVLAN(t, "eth0")
	if got := mustRun(t, cmd("nft", "-s", "list", "table", "ip", sourceNATTable)); got != before {
		t.Fatal("NAT changed")
	}
	if got := mustRun(t, cmd("ip", "-j", "rule", "show")); got != rules {
		t.Fatal("policy rules changed")
	}
	if _, err = e.captureVLANMoveQueues("eth0.10"); err != nil {
		t.Fatal("QoS not restored", err)
	}
	if err = e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	assertVLANID(t, 10)
	assertMovedVLAN(t, "eth0")
	if _, err = e.captureVLANMoveQueues("eth0.10"); err != nil {
		t.Fatal("rollback lost QoS", err)
	}
	if _, err = e.apply(next); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if e.Current.VLANs[0].Name != "eth0.10" || e.Current.VLANs[0].AutoInterface {
		t.Fatal("existing interface name regenerated")
	}
	restart := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err = restart.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	assertVLANID(t, 77)
}
func TestKernelVLANIDFailureRestoresOriginal(t *testing.T) {
	e, c := vlanMoveFixture(t)
	setupRetagQoS(t, e)
	for _, stage := range []string{"create", "address", "queue"} {
		failed := false
		runner := func(c Command) (string, error) {
			a := strings.Join(c.Args, " ")
			match := stage == "create" && strings.HasPrefix(a, "ip link add link eth0 ") || stage == "address" && strings.HasPrefix(a, "ip addr add ") || stage == "queue" && strings.HasPrefix(a, "tc qdisc replace ")
			if !failed && match {
				failed = true
				return "", errors.New("injected retag failure")
			}
			return execute(c)
		}
		e.Run = func(c Command) (string, error) {
			if c.VLANMove != nil {
				return "", executeVLANMove(*c.VLANMove, runner)
			}
			return execute(c)
		}
		if _, err := e.apply(retagConfig(c)); err == nil {
			t.Fatal("failure was ignored", stage)
		}
		if !failed || e.Pending != nil {
			t.Fatal("rollback incomplete", stage)
		}
		assertVLANID(t, 10)
		assertMovedVLAN(t, "eth0")
		if _, err := e.captureVLANMoveQueues("eth0.10"); err != nil {
			t.Fatal(stage, "QoS lost", err)
		}
	}
}
func TestKernelVLANIDCrashRecovery(t *testing.T) {
	e, c := vlanMoveFixture(t)
	setupRetagQoS(t, e)
	for _, stage := range []string{"delete", "create", "address", "queue"} {
		interrupted := false
		e.Run = func(c Command) (string, error) {
			if c.VLANMove == nil {
				return execute(c)
			}
			return "", executeVLANMove(*c.VLANMove, func(inner Command) (string, error) {
				out, err := execute(inner)
				a := strings.Join(inner.Args, " ")
				match := stage == "delete" && a == "ip link delete dev eth0.10" || stage == "create" && strings.HasPrefix(a, "ip link add link eth0 ") || stage == "address" && strings.HasPrefix(a, "ip addr add ") || stage == "queue" && strings.HasPrefix(a, "tc qdisc replace ")
				if err == nil && !interrupted && match {
					interrupted = true
					panic("simulated restart")
				}
				return out, err
			})
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("no crash", stage)
				}
			}()
			_, _ = e.apply(retagConfig(c))
		}()
		raw, err := os.ReadFile(filepath.Join(e.Dir, "pending.json"))
		if err != nil {
			t.Fatal(err)
		}
		var journal Journal
		if json.Unmarshal(raw, &journal) != nil {
			t.Fatal("bad journal")
		}
		restart := &Engine{Dir: e.Dir, Current: c, Pending: &journal, Run: execute}
		if err = restart.rollbackLocked(); err != nil {
			t.Fatal(stage, err)
		}
		assertVLANID(t, 10)
		assertMovedVLAN(t, "eth0")
		if _, err = restart.captureVLANMoveQueues("eth0.10"); err != nil {
			t.Fatal(stage, err)
		}
		e = restart
	}
}
func TestKernelVLANIDProtectsUnmanagedQueuesAndDuplicates(t *testing.T) {
	e, c := vlanMoveFixture(t)
	next := retagConfig(c)
	mustRun(t, cmd("ip", "link", "add", "link", "eth0", "name", "occupied", "type", "vlan", "id", "77"))
	if _, err := e.plan(next); err == nil {
		t.Fatal("duplicate runtime VLAN accepted")
	}
	mustRun(t, cmd("ip", "link", "del", "occupied"))
	mustRun(t, cmd("tc", "qdisc", "add", "dev", "eth0.10", "root", "fq_codel"))
	if _, err := e.plan(next); err == nil || !strings.Contains(err.Error(), "unmanaged queues") {
		t.Fatal("unmanaged queue would be lost", err)
	}
	assertVLANID(t, 10)
}
func TestLiveVLANIDReadOnly(t *testing.T) {
	path := os.Getenv("NATDECK_LIVE_VLAN_ID_CONFIG")
	if path == "" {
		t.Skip("explicit read-only audit")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if json.Unmarshal(before, &c) != nil {
		t.Fatal("bad config")
	}
	e := &Engine{Dir: filepath.Dir(path), Current: c, Run: execute, ManageFRR: true}
	next := copyVRFConfig(c)
	found := false
	for i, v := range next.VLANs {
		if v.Name == "enp130s0f1.11" {
			next.VLANs[i].ID = 4093
			found = true
		}
	}
	if !found {
		t.Fatal("client VLAN not found")
	}
	p, err := e.plan(next)
	if err != nil {
		t.Fatal(err)
	}
	moves := 0
	for _, s := range p.Steps {
		if s.Do.VLANMove != nil {
			moves++
			if s.Do.VLANMove.TargetID != 4093 || s.Do.VLANMove.State.VLAN.ID != 11 || s.Do.VLANMove.Queues == nil || len(s.Do.VLANMove.Queues.Profiles) == 0 {
				t.Fatal("incomplete retag/QoS snapshot")
			}
		}
	}
	if moves != 1 {
		t.Fatal("expected exactly one retag", moves)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before) {
		t.Fatal("read-only audit changed config")
	}
	t.Log("Read-only client VLAN ID plan preserves references and captures enabled QoS; no operations executed")
}
func TestKernelVLANIDVRFAndDisabled(t *testing.T) {
	e := kernelEngine(t)
	c := vrfFixture()
	c.VRFClients[0].DefaultGateway = "192.0.2.2"
	c.VRFClients[0].DefaultInterface = "eth0.20"
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	next := copyVRFConfig(c)
	next.VLANs[1].ID = 88
	if _, err := e.apply(next); err != nil {
		t.Fatal(err)
	}
	links, err := readMoveLinks(execute)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name == "eth0.20" && (l.Info.Data.ID != 88 || l.Master != "vrf-ogero") {
			t.Fatal("VRF lost", l)
		}
	}
	if err = e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	c.VLANs[1].Disabled = true
	if _, err = e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	c.VLANs[1].ID = 89
	if _, err = e.apply(c); err != nil {
		t.Fatal(err)
	}
	links, err = readMoveLinks(execute)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name == "eth0.20" && (l.Info.Data.ID != 89 || containsFlag(l.Flags, "UP")) {
			t.Fatal("disabled state lost", l)
		}
	}
	if err = e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
}

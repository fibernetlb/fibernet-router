package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func unitGuard(name, destination string) ForwardingGuard {
	return ForwardingGuard{Name: name, Ingress: "eth0", Destination: destination, Egress: "eth1"}
}

func TestGuardValidationScopeAndSafety(t *testing.T) {
	tests := []struct {
		name      string
		change    func(*Config)
		wantError bool
	}{
		{"explicit prefix", func(c *Config) {}, false},
		{"blank name", func(c *Config) { c.ForwardingGuards[0].Name = "   " }, true},
		{"multiline name", func(c *Config) { c.ForwardingGuards[0].Name = "one\ntwo" }, true},
		{"long name", func(c *Config) { c.ForwardingGuards[0].Name = strings.Repeat("a", 65) }, true},
		{"duplicate name", func(c *Config) {
			c.ForwardingGuards = append(c.ForwardingGuards, unitGuard("clients", "198.51.100.0/24"))
		}, true},
		{"noncanonical network", func(c *Config) { c.ForwardingGuards[0].Destination = "203.0.113.7/24" }, true},
		{"all destinations", func(c *Config) { c.ForwardingGuards[0].Destination = "0.0.0.0/0" }, true},
		{"unspecified host", func(c *Config) { c.ForwardingGuards[0].Destination = "0.0.0.0/32" }, true},
		{"loopback", func(c *Config) { c.ForwardingGuards[0].Destination = "127.0.0.0/8" }, true},
		{"multicast", func(c *Config) { c.ForwardingGuards[0].Destination = "224.0.0.0/4" }, true},
		{"prefix overlaps multicast", func(c *Config) { c.ForwardingGuards[0].Destination = "192.0.0.0/2" }, true},
		{"IPv6", func(c *Config) { c.ForwardingGuards[0].Destination = "2001:db8::/32" }, true},
		{"management host", func(c *Config) { c.ForwardingGuards[0].Destination = "111.1.1.30/32" }, true},
		{"upstream host", func(c *Config) { c.ForwardingGuards[0].Destination = "111.1.1.254/32" }, true},
		{"management containing prefix", func(c *Config) { c.ForwardingGuards[0].Destination = "111.1.1.0/24" }, true},
		{"ingress injection", func(c *Config) { c.ForwardingGuards[0].Ingress = "eth0;reboot" }, true},
		{"egress injection", func(c *Config) { c.ForwardingGuards[0].Egress = "eth1\naccept" }, true},
		{"loopback ingress", func(c *Config) { c.ForwardingGuards[0].Ingress = "lo" }, true},
		{"loopback egress", func(c *Config) { c.ForwardingGuards[0].Egress = "lo" }, true},
		{"offload while NAT disabled", func(c *Config) { c.NAT.FlowOffload = true }, true},
		{"offload with disabled guard", func(c *Config) { c.NAT.FlowOffload = true; c.ForwardingGuards[0].Disabled = true }, false},
		{"disabled guard still validated", func(c *Config) { c.ForwardingGuards[0].Disabled = true; c.ForwardingGuards[0].Destination = "bad" }, true},
		{"overlap conflicting egress", func(c *Config) {
			g := unitGuard("narrower", "203.0.113.128/25")
			g.Egress = "eth2"
			c.ForwardingGuards = append(c.ForwardingGuards, g)
		}, true},
		{"overlap same egress", func(c *Config) {
			c.ForwardingGuards = append(c.ForwardingGuards, unitGuard("narrower", "203.0.113.128/25"))
		}, false},
		{"overlap different ingress", func(c *Config) {
			g := unitGuard("other clients", "203.0.113.128/25")
			g.Ingress = "eth2"
			g.Egress = "eth3"
			c.ForwardingGuards = append(c.ForwardingGuards, g)
		}, false},
		{"disabled conflict", func(c *Config) {
			g := unitGuard("inactive", "203.0.113.128/25")
			g.Egress = "eth2"
			g.Disabled = true
			c.ForwardingGuards = append(c.ForwardingGuards, g)
		}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := Config{ForwardingGuards: []ForwardingGuard{unitGuard("clients", "203.0.113.0/24")}}
			test.change(&c)
			if err := validateGuards(c); (err != nil) != test.wantError {
				t.Fatalf("validateGuards() = %v; want error %v", err, test.wantError)
			}
		})
	}
	var c Config
	for i := 0; i < 64; i++ {
		c.ForwardingGuards = append(c.ForwardingGuards, unitGuard(fmt.Sprintf("guard-%d", i), "203.0.113.0/24"))
	}
	if err := validateGuards(c); err != nil {
		t.Fatalf("64 guards rejected: %v", err)
	}
	c.ForwardingGuards = append(c.ForwardingGuards, unitGuard("guard-64", "203.0.113.0/24"))
	if err := validateGuards(c); err == nil {
		t.Fatal("65 guards accepted")
	}
}

func TestGuardUnionProtectsBothTransactionsWithoutMutatingInputs(t *testing.T) {
	old := Config{ForwardingGuards: []ForwardingGuard{unitGuard("old name", "203.0.113.0/24")}}
	next := Config{ForwardingGuards: []ForwardingGuard{unitGuard("renamed", "203.0.113.0/24"), unitGuard("new path", "198.51.100.0/24"), unitGuard("inactive", "192.0.2.0/24")}}
	next.ForwardingGuards[2].Disabled = true
	beforeOld, _ := json.Marshal(old)
	beforeNext, _ := json.Marshal(next)
	combined := guardUnion(old, next)
	if len(combined.ForwardingGuards) != 2 {
		t.Fatalf("union should deduplicate identical matches and omit disabled guards: %+v", combined.ForwardingGuards)
	}
	seen := map[string]bool{}
	for _, g := range combined.ForwardingGuards {
		if g.Disabled {
			t.Fatal("disabled guard entered active union")
		}
		seen[g.Destination] = true
	}
	if !seen["203.0.113.0/24"] || !seen["198.51.100.0/24"] {
		t.Fatal("union omitted a committed or proposed protection")
	}
	combined.ForwardingGuards[0].Name = "mutated union"
	afterOld, _ := json.Marshal(old)
	afterNext, _ := json.Marshal(next)
	if !reflect.DeepEqual(beforeOld, afterOld) || !reflect.DeepEqual(beforeNext, afterNext) {
		t.Fatal("union shares or mutates caller-owned guard slices")
	}
}

func TestGuardNFTFiltersWrongEgressRegardlessOfConnectionState(t *testing.T) {
	c := Config{ForwardingGuards: []ForwardingGuard{unitGuard("clients", "203.0.113.0/24"), unitGuard("disabled", "198.51.100.0/24")}}
	c.ForwardingGuards[1].Disabled = true
	rules := guardNFT(c)
	for _, required := range []string{"table inet natdeck_guard", "Managed by Natdeck forwarding guards", "hook forward", "iifname", "eth0", "ip daddr", "203.0.113.0/24", "oifname !=", "eth1", "drop"} {
		if !strings.Contains(rules, required) {
			t.Fatalf("missing guard behavior %q:\n%s", required, rules)
		}
	}
	for _, forbidden := range []string{"198.51.100.0/24", "ct state", "flush ruleset", "masquerade", "flow add", "ip_forward", "ip route"} {
		if strings.Contains(rules, forbidden) {
			t.Fatalf("guard incorrectly contains %q:\n%s", forbidden, rules)
		}
	}
	if strings.Contains(guardNFT(Config{}), "drop") {
		t.Fatal("empty configuration must not install drop rules")
	}
}

type guardNFTMock struct {
	t            *testing.T
	ruleset      string
	table        string
	tables       string
	rulesetError error
	tableError   error
	tablesError  error
	checkError   error
	calls        []Command
}

func newGuardNFTMock(t *testing.T) *guardNFTMock {
	return &guardNFTMock{t: t, ruleset: `{"nftables":[]}`, tables: `{"nftables":[]}`, tableError: errors.New("Error: No such file or directory")}
}

func (m *guardNFTMock) run(c Command) (string, error) {
	m.t.Helper()
	m.calls = append(m.calls, c)
	joined := strings.Join(c.Args, " ")
	if len(c.Args) == 0 || c.Args[0] != "nft" {
		m.t.Fatalf("guard must not enable forwarding, install routes, or run other commands: %+v", c)
	}
	switch {
	case strings.Contains(joined, "list ruleset"):
		return m.ruleset, m.rulesetError
	case strings.Contains(joined, "list table inet natdeck_guard"):
		return m.table, m.tableError
	case strings.Contains(joined, "list tables"):
		return m.tables, m.tablesError
	case strings.Contains(joined, "--check") || strings.Contains(joined, " -c "):
		return "", m.checkError
	case joined == "nft -f -":
		return "", nil
	default:
		m.t.Fatalf("unexpected nft operation: %+v", c)
		return "", errors.New("unexpected mock operation")
	}
}

func guardStepInputs(steps []Step, undo bool) string {
	var inputs []string
	for _, s := range steps {
		if undo {
			inputs = append(inputs, s.Undo.Input)
		} else {
			inputs = append(inputs, s.Do.Input)
		}
	}
	return strings.Join(inputs, "\n")
}

func TestGuardStepsRetainCommittedProtectionWhenRuntimeTableIsMissing(t *testing.T) {
	m := newGuardNFTMock(t)
	old := Config{ForwardingGuards: []ForwardingGuard{unitGuard("old", "203.0.113.0/24")}}
	next := Config{ForwardingGuards: []ForwardingGuard{unitGuard("new", "198.51.100.0/24")}}
	e := &Engine{Current: old, Run: m.run}
	before, after, err := e.guardSteps(next)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) == 0 || len(after) == 0 {
		t.Fatal("replacement needs an early union and a final proposed guard set")
	}
	pre, post := guardStepInputs(before, false), guardStepInputs(after, false)
	if !strings.Contains(pre, "203.0.113.0/24") || !strings.Contains(pre, "198.51.100.0/24") {
		t.Fatal("early step does not protect both old and new paths")
	}
	if strings.Contains(post, "203.0.113.0/24") || !strings.Contains(post, "198.51.100.0/24") {
		t.Fatal("final step does not match proposed guards")
	}
	undoFinal := guardStepInputs(after, true)
	if !strings.Contains(undoFinal, "203.0.113.0/24") || !strings.Contains(undoFinal, "198.51.100.0/24") {
		t.Fatal("undoing finalization must protect both paths while network changes are reversed")
	}
	undoEarly := guardStepInputs(before, true)
	if !strings.Contains(undoEarly, "203.0.113.0/24") || strings.Contains(undoEarly, "198.51.100.0/24") {
		t.Fatal("the last undo must rebuild committed guards even when runtime table was absent")
	}
	for _, call := range m.calls {
		if strings.Join(call.Args, " ") == "nft -f -" {
			t.Fatal("plan generation must not apply the nft batch")
		}
	}
}

func TestGuardStepsRefuseOffloadAndUnownedOrUnreadableState(t *testing.T) {
	active := Config{ForwardingGuards: []ForwardingGuard{unitGuard("clients", "203.0.113.0/24")}}
	tests := []struct {
		name  string
		setup func(*guardNFTMock, *Engine)
	}{
		{"committed offload requires separate change", func(m *guardNFTMock, e *Engine) { e.Current.NAT.FlowOffload = true }},
		{"external flowtable", func(m *guardNFTMock, e *Engine) {
			m.ruleset = `{"nftables":[{"flowtable":{"family":"inet","table":"other","name":"fast","hook":"ingress","prio":0,"dev":["eth0"]}}]}`
		}},
		{"unowned guard table", func(m *guardNFTMock, e *Engine) {
			m.tableError = nil
			m.table = `{"nftables":[{"table":{"family":"inet","name":"natdeck_guard","comment":"Another application"}}]}`
		}},
		{"ruleset read denied", func(m *guardNFTMock, e *Engine) { m.rulesetError = errors.New("permission denied") }},
		{"invalid ruleset JSON", func(m *guardNFTMock, e *Engine) { m.ruleset = `not-json` }},
		{"invalid table JSON", func(m *guardNFTMock, e *Engine) { m.tableError = nil; m.table = `not-json` }},
		{"missing table cannot be confirmed", func(m *guardNFTMock, e *Engine) { m.tablesError = errors.New("permission denied") }},
		{"invalid table inventory", func(m *guardNFTMock, e *Engine) { m.tables = `not-json` }},
		{"listed table cannot be inspected", func(m *guardNFTMock, e *Engine) {
			m.tableError = errors.New("permission denied")
			m.tables = `{"nftables":[{"table":{"family":"inet","name":"natdeck_guard"}}]}`
		}},
		{"nft validation failed", func(m *guardNFTMock, e *Engine) { m.checkError = errors.New("invalid nft batch") }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			m := newGuardNFTMock(t)
			e := &Engine{Run: m.run}
			test.setup(m, e)
			if _, _, err := e.guardSteps(active); err == nil {
				t.Fatal("unsafe or unreadable state accepted")
			}
			for _, call := range m.calls {
				if strings.Join(call.Args, " ") == "nft -f -" {
					t.Fatal("failed preflight changed nftables")
				}
			}
		})
	}
}

func TestGuardRefreshAndDisablePreserveRollbackBaseline(t *testing.T) {
	old := Config{ForwardingGuards: []ForwardingGuard{unitGuard("committed", "203.0.113.0/24")}}
	m := newGuardNFTMock(t)
	e := &Engine{Current: old, Run: m.run}
	before, after, err := e.guardSteps(old)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) == 0 || len(after) != 0 {
		t.Fatal("unchanged guards still need an early runtime repair, without redundant finalization")
	}
	if !strings.Contains(guardStepInputs(before, false), "203.0.113.0/24") {
		t.Fatal("unchanged committed guard was not repaired")
	}
	disabled := Config{ForwardingGuards: []ForwardingGuard{old.ForwardingGuards[0]}}
	disabled.ForwardingGuards[0].Disabled = true
	before, after, err = e.guardSteps(disabled)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) == 0 || len(after) == 0 {
		t.Fatal("disabling requires early old protection and delayed removal")
	}
	if strings.Contains(guardStepInputs(after, false), "counter drop") || !strings.Contains(guardStepInputs(after, false), "delete table inet natdeck_guard") {
		t.Fatal("disabled-only final configuration must remove its table")
	}
	if !strings.Contains(guardStepInputs(before, true), "203.0.113.0/24") || !strings.Contains(guardStepInputs(after, true), "203.0.113.0/24") {
		t.Fatal("disabling guard must remain reversible to the committed baseline")
	}
}

func TestGuardlessConfigurationDoesNotInspectOrMutateNftables(t *testing.T) {
	m := newGuardNFTMock(t)
	e := &Engine{Run: m.run}
	before, after, err := e.guardSteps(Config{})
	if err != nil || len(before) != 0 || len(after) != 0 {
		t.Fatalf("empty plan: before=%v after=%v error=%v", before, after, err)
	}
	if err := e.restoreGuards(Config{}); err != nil {
		t.Fatal(err)
	}
	if len(m.calls) != 0 {
		t.Fatalf("legacy guardless config should not require nft operations: %+v", m.calls)
	}
}

func TestRestoreGuardsRebuildsUnionWithIdempotentAtomicBatches(t *testing.T) {
	m := newGuardNFTMock(t)
	e := &Engine{Run: m.run}
	old := Config{ForwardingGuards: []ForwardingGuard{unitGuard("old", "203.0.113.0/24")}}
	next := Config{ForwardingGuards: []ForwardingGuard{unitGuard("next", "198.51.100.0/24")}}
	for i := 0; i < 2; i++ {
		if i == 1 {
			m.tableError = nil
			m.table = `{"nftables":[{"table":{"family":"inet","name":"natdeck_guard","comment":"Managed by Natdeck forwarding guards"}}]}`
		}
		if err := e.restoreGuards(old, next); err != nil {
			t.Fatalf("restore attempt %d: %v", i, err)
		}
	}
	var batches []string
	for _, call := range m.calls {
		if strings.Join(call.Args, " ") == "nft -f -" {
			batches = append(batches, call.Input)
		}
	}
	if len(batches) != 2 {
		t.Fatalf("expected one atomic restore batch per attempt, got %d", len(batches))
	}
	for _, batch := range batches {
		add, del := strings.Index(batch, "add table inet natdeck_guard"), strings.Index(batch, "delete table inet natdeck_guard")
		if add < 0 || del < add {
			t.Fatal("restore must tolerate an absent or present owned table in one atomic batch")
		}
		if !strings.Contains(batch, "203.0.113.0/24") || !strings.Contains(batch, "198.51.100.0/24") {
			t.Fatal("restart must retain committed and provisional protection")
		}
		if strings.Contains(batch, "flush ruleset") {
			t.Fatal("restore must preserve unrelated firewall state")
		}
	}
}

func TestGuardStepsRequireCommittedRemovalBeforeEnablingOffload(t *testing.T) {
	for _, remove := range []bool{false, true} {
		name := "disabled"
		if remove {
			name = "deleted"
		}
		t.Run(name, func(t *testing.T) {
			m := newGuardNFTMock(t)
			old := Config{ForwardingGuards: []ForwardingGuard{unitGuard("committed", "203.0.113.0/24")}}
			next := Config{NAT: NAT{FlowOffload: true}}
			if !remove {
				next.ForwardingGuards = []ForwardingGuard{old.ForwardingGuards[0]}
				next.ForwardingGuards[0].Disabled = true
			}
			// Each proposed configuration is valid by itself; the transition is
			// unsafe because rollback must still restore the committed guard.
			if err := validateGuards(next); err != nil {
				t.Fatal(err)
			}
			e := &Engine{Current: old, Run: m.run}
			before, after, err := e.guardSteps(next)
			if err == nil {
				t.Fatal("enabling offload in the same transaction as guard removal was accepted")
			}
			if len(before) != 0 || len(after) != 0 {
				t.Fatal("rejected transition returned executable guard steps")
			}
			for _, c := range m.calls {
				if strings.Join(c.Args, " ") == "nft -f -" {
					t.Fatal("rejected transition mutated nftables")
				}
			}
		})
	}
}

func TestGuardRollbackRestoresProtectionBeforeNetworkUndo(t *testing.T) {
	for _, failProtection := range []bool{false, true} {
		name := "restored before undo"
		if failProtection {
			name = "failed protection blocks undo"
		}
		t.Run(name, func(t *testing.T) {
			m := newGuardNFTMock(t)
			if failProtection {
				m.checkError = errors.New("guard validation unavailable")
			}
			old := Config{ForwardingGuards: []ForwardingGuard{unitGuard("old", "203.0.113.0/24")}}
			next := Config{ForwardingGuards: []ForwardingGuard{unitGuard("proposed", "198.51.100.0/24")}}
			undo := cmd("ip", "link", "set", "dev", "eth1", "up")
			journal := &Journal{Previous: old, Proposed: next, Undo: []Command{undo}}
			var applied []string
			undoCalls := 0
			e := &Engine{Dir: t.TempDir(), Current: old, Pending: journal}
			e.Run = func(c Command) (string, error) {
				if reflect.DeepEqual(c, undo) {
					undoCalls++
					if len(applied) != 1 || !strings.Contains(applied[0], "203.0.113.0/24") || !strings.Contains(applied[0], "198.51.100.0/24") {
						t.Fatal("network undo ran before committed and proposed protection was restored")
					}
					return "", nil
				}
				out, err := m.run(c)
				if err == nil && strings.Join(c.Args, " ") == "nft -f -" {
					applied = append(applied, c.Input)
				}
				return out, err
			}
			err := e.rollbackLocked()
			if failProtection {
				if err == nil || undoCalls != 0 || len(applied) != 0 {
					t.Fatal("failed guard restoration must stop rollback before mutations")
				}
				if e.Pending != journal || len(journal.Undo) != 1 {
					t.Fatal("failed protection discarded the recoverable undo journal")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if undoCalls != 1 || e.Pending != nil || !reflect.DeepEqual(e.Current, old) {
				t.Fatal("rollback did not finish at the committed configuration")
			}
			if len(applied) != 2 || !strings.Contains(applied[1], "203.0.113.0/24") || strings.Contains(applied[1], "198.51.100.0/24") {
				t.Fatal("rollback did not finish with exactly the committed guard restrictions")
			}
		})
	}
}

func TestGuardManagedRestoreKeepsProtectionWhenDiscoveryFails(t *testing.T) {
	m := newGuardNFTMock(t)
	desired := Config{
		ForwardingGuards: []ForwardingGuard{unitGuard("committed", "203.0.113.0/24")},
		Routes:           []Route{{Destination: "198.51.100.0/24", Gateway: "192.0.2.1", Interface: "eth1", Metric: 100}},
	}
	discoveryFailure := errors.New("route discovery unavailable")
	protected, discoveryCalls, mutationCalls := false, 0, 0
	e := &Engine{Dir: t.TempDir(), Current: desired}
	e.Run = func(c Command) (string, error) {
		if strings.Join(c.Args, " ") == "ip -j -4 route show exact 198.51.100.0/24" {
			discoveryCalls++
			if !protected {
				t.Fatal("managed discovery started before the committed guard was restored")
			}
			return "", discoveryFailure
		}
		out, err := m.run(c)
		if err == nil && strings.Join(c.Args, " ") == "nft -f -" {
			mutationCalls++
			protected = strings.Contains(c.Input, "203.0.113.0/24") && strings.Contains(c.Input, "counter drop")
		}
		return out, err
	}
	if err := e.restoreManaged(); !errors.Is(err, discoveryFailure) {
		t.Fatalf("expected discovery failure, got %v", err)
	}
	if discoveryCalls != 1 || mutationCalls != 1 || !protected {
		t.Fatal("failed discovery lost the already-restored protection")
	}
	if !reflect.DeepEqual(e.Current, desired) || e.Pending != nil {
		t.Fatal("failed discovery changed the committed configuration or started a transaction")
	}
}

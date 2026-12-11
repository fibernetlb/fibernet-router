package main

import (
	"encoding/json"
	"testing"
)

func TestQoSProviderContextsManagedServerGateway(t *testing.T) {
	provider := map[string]any{"ifname": "wan0", "master": "vrf-ogero", "flags": []string{"UP"}, "linkinfo": map[string]string{"info_kind": "vlan", "info_slave_kind": "vrf"}}
	for _, tc := range []struct {
		name, kind, alias string
		allowed           bool
	}{
		{"fiber-egress", "veth", "FIBER server-only Internet gateway", true},
		{"fiber-egress", "veth", "", false},
		{"other-veth", "veth", "FIBER server-only Internet gateway", false},
		{"fiber-egress", "vlan", "FIBER server-only Internet gateway", false},
		{"wan1", "vlan", "", false},
		{"dummy0", "dummy", "", true},
	} {
		other := map[string]any{"ifname": tc.name, "master": "vrf-ogero", "flags": []string{"UP"}, "ifalias": tc.alias, "linkinfo": map[string]string{"info_kind": tc.kind, "info_slave_kind": "vrf"}}
		raw, _ := json.Marshal([]any{provider, other})
		s := &Server{Engine: &Engine{Run: func(Command) (string, error) { return string(raw), nil }}}
		got, err := s.qosProviderContexts([]string{"wan0"})
		if tc.allowed {
			if err != nil || got["wan0"] != "vrf-ogero" {
				t.Fatalf("%+v: %v %v", tc, got, err)
			}
		} else if err == nil {
			t.Fatalf("accepted a second provider transport: %+v", tc)
		}
	}
}

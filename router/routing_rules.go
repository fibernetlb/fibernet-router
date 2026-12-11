package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

type RoutingRule struct {
	MainDNATReply bool `json:"mainDNATReply,omitempty"`
	ItemNotes
	Name        string `json:"name"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Ingress     string `json:"ingress,omitempty"`
	IngressVLAN int    `json:"ingressVlan,omitempty"`
	RoutingMark string `json:"routingMark,omitempty"`
	TableID     int    `json:"tableId"`
	Action      string `json:"action"`
	Disabled    bool   `json:"disabled,omitempty"`
}
type routingRuleState struct {
	Active    bool   `json:"active"`
	Reason    string `json:"reason,omitempty"`
	Interface string `json:"interface,omitempty"`
}

func automaticPolicyTable(c Config, t PolicyTable) PolicyTable {
	if !t.AutoInterface {
		return t
	}
	gw, err := netip.ParseAddr(t.Gateway)
	if err != nil {
		t.Disabled = true
		return t
	}
	best := -1
	name := ""
	ambiguous := false
	for _, a := range c.Addresses {
		if a.Disabled || !interfaceAvailable(c, a.Interface) || interfaceRoutingVRF(c, a.Interface) != "" {
			continue
		}
		p, e := netip.ParsePrefix(a.CIDR)
		if e != nil || !p.Addr().Is4() || !p.Contains(gw) || p.Addr() == gw {
			continue
		}
		if p.Bits() > best {
			best = p.Bits()
			name = a.Interface
			ambiguous = false
		} else if p.Bits() == best && name != a.Interface {
			ambiguous = true
		}
	}
	if name == "" || ambiguous {
		t.Disabled = true
	} else {
		t.Interface = name
	}
	return t
}
func routingTableIndex(c Config) map[int]PolicyTable {
	tables := map[int]PolicyTable{}
	for _, t := range allPolicyTables(c) {
		tables[t.ID] = effectivePolicyTable(c, t)
	}
	return tables
}
func runtimeRoutingRule(c Config, r RoutingRule, cached ...map[int]PolicyTable) (RoutingRule, routingRuleState) {
	state := routingRuleState{Interface: r.Ingress}
	if r.Disabled {
		state.Reason = "Disabled"
		return r, state
	}
	if r.RoutingMark != "" {
		state.Reason = "MikroTik routing mark is not configured: " + r.RoutingMark
		return r, state
	}
	if r.IngressVLAN > 0 {
		// A known system name is a durable reference across VLAN retags/moves.
		// The original VLAN ID resolves an interface only while still unbound.
		bound := false
		for _, v := range c.VLANs {
			if r.Ingress != "" && v.Name == r.Ingress {
				bound = true
			}
		}
		found := bound
		for _, v := range c.VLANs {
			if !bound && v.ID == r.IngressVLAN {
				if found {
					state.Reason = "Ingress VLAN is ambiguous"
					return r, state
				}
				r.Ingress = v.Name
				found = true
			}
		}
		if !found {
			state.Reason = fmt.Sprintf("Ingress VLAN %d is missing", r.IngressVLAN)
			return r, state
		}
	}
	state.Interface = r.Ingress
	if r.Ingress != "" && !interfaceAvailable(c, r.Ingress) {
		state.Reason = "Ingress interface is disabled"
		return r, state
	}
	tables := map[int]PolicyTable{}
	if len(cached) > 0 {
		tables = cached[0]
	} else {
		tables = routingTableIndex(c)
	}
	if t, found := tables[r.TableID]; found {
		t = effectivePolicyTable(c, t)
		if t.Disabled {
			state.Reason = "Routing table is disabled or its gateway/interface is unavailable"
			return r, state
		}
		state.Active = true
		return r, state
	}
	state.Reason = "Routing table is missing"
	return r, state
}
func validateRoutingRules(c Config) error {
	if len(c.RoutingRules) > 512 {
		return errors.New("routing rules support up to 512 rows")
	}
	seen := map[string]bool{}
	for _, r := range c.RoutingRules {
		if !validVLANLabel(r.Name) || strings.TrimSpace(r.Name) == "" || seen[r.Name] {
			return errors.New("routing rules require unique single-line names up to 64 characters")
		}
		seen[r.Name] = true
		if !prefix(r.Source, false) || !prefix(r.Destination, false) || r.TableID < 100 || r.TableID > 19999 || r.Ingress != "" && !validIface(r.Ingress) || r.IngressVLAN < 0 || r.IngressVLAN > 4094 || len(r.RoutingMark) > 64 || strings.ContainsAny(r.RoutingMark, "\r\n") {
			return errors.New("routing rule needs canonical IPv4 source/destination, valid table and optional ingress")
		}
		if r.MainDNATReply && (r.RoutingMark != "" || r.Destination == "0.0.0.0/0") {
			return errors.New("Main-table DNAT reply routing needs a specific client destination and no RouterOS mark")
		}
		if r.Action != "lookup" {
			return errors.New("routing rule action must be lookup")
		}
	}
	return nil
}
func nativeRoutingCommand(c Config, r RoutingRule, index int, verb string, cached ...map[int]PolicyTable) (Command, bool) {
	r, state := runtimeRoutingRule(c, r, cached...)
	if !state.Active {
		return Command{}, false
	}
	a := []string{"ip", "-4", "rule", verb, "priority", strconv.Itoa(100 + index), "from", r.Source, "to", r.Destination}
	if r.Ingress != "" {
		a = append(a, "iif", r.Ingress)
	}
	mark := "0x0/0xffffffff"
	if r.MainDNATReply {
		mark = "0x4e4600fe/0xffffffff"
	}
	a = append(a, "fwmark", mark, "lookup", strconv.Itoa(r.TableID), "protocol", "250")
	return cmd(a...), true
}
func nativeRoutingMatches(row map[string]any, command Command) bool {
	a := command.Args
	get := func(k string) string { return moveRouteValue(a, k) }
	canonical := func(s string) string {
		if s == "all" || s == "" {
			return "0.0.0.0/0"
		}
		if !strings.Contains(s, "/") {
			return s + "/32"
		}
		return s
	}
	if jsonNumber(row["priority"]) != jsonNumber(get("priority")) || jsonNumber(row["table"]) != jsonNumber(get("lookup")) || jsonNumber(row["protocol"]) != 250 || jsonNumber(row["fwmark"]) != jsonNumber(strings.Split(get("fwmark"), "/")[0]) || (row["fwmask"] != nil && jsonNumber(row["fwmask"]) != 0xffffffff) {
		return false
	}
	text := func(key string) string {
		if v, ok := row[key]; ok {
			return fmt.Sprint(v)
		}
		return ""
	}
	network := func(key string) string {
		value := text(key)
		if value != "" && value != "all" && !strings.Contains(value, "/") {
			if length, ok := row[key+"len"]; ok {
				value += "/" + strconv.Itoa(int(jsonNumber(length)))
			}
		}
		return canonical(value)
	}
	if _, hasMark := row["fwmark"]; !hasMark {
		return false
	}
	if network("src") != get("from") || network("dst") != get("to") || text("iif") != get("iif") {
		return false
	}
	for k := range row {
		switch k {
		case "priority", "table", "protocol", "fwmark", "fwmask", "src", "dst", "srclen", "dstlen", "iif":
		default:
			return false
		}
	}
	return true
}
func (e *Engine) nativeRoutingSteps(c Config) ([]Step, []Step, error) {
	owner := e.Current
	if e.restorePolicyOwner != nil {
		owner = *e.restorePolicyOwner
	}
	if len(c.RoutingRules) == 0 && len(owner.RoutingRules) == 0 {
		return nil, nil, nil
	}
	old, wanted := map[int]Command{}, map[int]Command{}
	oldTables, newTables := routingTableIndex(owner), routingTableIndex(c)
	for i, r := range owner.RoutingRules {
		if command, ok := nativeRoutingCommand(owner, r, i, "add", oldTables); ok {
			old[100+i] = command
		}
	}
	for i, r := range c.RoutingRules {
		if command, ok := nativeRoutingCommand(c, r, i, "add", newTables); ok {
			wanted[100+i] = command
		}
	}
	out, err := e.Run(cmd("ip", "-j", "-4", "rule", "show"))
	if err != nil {
		return nil, nil, err
	}
	var rows []map[string]any
	if json.Unmarshal([]byte(out), &rows) != nil {
		return nil, nil, errors.New("cannot inspect native routing rules")
	}
	present := map[int]Command{}
	for _, row := range rows {
		priority := int(jsonNumber(row["priority"]))
		_, need := wanted[priority]
		_, owned := old[priority]
		if jsonNumber(row["protocol"]) != 250 && !need && !owned {
			continue
		}
		previous, ok := old[priority]
		if !ok || !nativeRoutingMatches(row, previous) || present[priority].Args != nil {
			return nil, nil, fmt.Errorf("native routing priority %d contains an unowned or modified rule", priority)
		}
		present[priority] = previous
	}
	var before, after []Step
	for i, r := range c.RoutingRules {
		priority := 100 + i
		desired, ok := wanted[priority]
		if !ok {
			continue
		}
		previous, exists := present[priority]
		if exists && same(previous, desired) {
			continue
		}
		if exists {
			remove := previous
			remove.Args = append([]string{}, previous.Args...)
			remove.Args[3] = "del"
			before = append(before, Step{"Replace native routing rule " + r.Name, remove, previous})
		}
		undo := desired
		undo.Args = append([]string{}, desired.Args...)
		undo.Args[3] = "del"
		before = append(before, Step{"Add native routing rule " + r.Name, desired, undo})
	}
	for i, r := range owner.RoutingRules {
		priority := 100 + i
		if _, keep := wanted[priority]; keep {
			continue
		}
		previous, exists := present[priority]
		if !exists {
			continue
		}
		remove := previous
		remove.Args = append([]string{}, previous.Args...)
		remove.Args[3] = "del"
		after = append(after, Step{"Remove native routing rule " + r.Name, remove, previous})
	}
	return before, after, nil
}
func (s *Server) routingRuleStatusAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/routing-rules/status" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	c := s.Engine.Current
	if s.Engine.Pending != nil {
		c = s.Engine.Pending.Proposed
	}
	index := routingTableIndex(c)
	states := map[string]routingRuleState{}
	for _, rule := range c.RoutingRules {
		_, states[rule.Name] = runtimeRoutingRule(c, rule, index)
	}
	tables := map[int]map[string]any{}
	for _, t := range allPolicyTables(c) {
		t = effectivePolicyTable(c, t)
		tables[t.ID] = map[string]any{"active": !t.Disabled, "interface": t.Interface, "gateway": t.Gateway}
	}
	reply(w, map[string]any{"rules": states, "tables": tables, "clients": clientPathStates(c)})
	return true
}

// A routing table can also be referenced by exact, journaled native lookup
// rules. Those selectors are owned by this separate planner, not foreign marks.
func (e *Engine) ownsNativeRoutingRule(row map[string]any) bool {
	if jsonNumber(row["protocol"]) != 250 {
		return false
	}
	owner := e.Current
	if e.restorePolicyOwner != nil {
		owner = *e.restorePolicyOwner
	}
	index := int(jsonNumber(row["priority"])) - 100
	if index < 0 || index >= len(owner.RoutingRules) {
		return false
	}
	command, ok := nativeRoutingCommand(owner, owner.RoutingRules[index], index, "add")
	return ok && nativeRoutingMatches(row, command)
}

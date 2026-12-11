package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type vlanMoveRunner = func(Command) (string, error)

// A parent change recreates the VLAN with the same name. The transaction keeps
// interface-name references stable and repairs the original link on any failure.
type VLANMoveOperation struct {
	From      string          `json:"from"`
	To        string          `json:"to"`
	TargetMAC string          `json:"targetMAC,omitempty"`
	SourceID  int             `json:"sourceId,omitempty"`
	TargetID  int             `json:"targetId,omitempty"`
	Queues    *VLANMoveQueues `json:"queues,omitempty"`
	Lock      string          `json:"lock"`
	Recover   bool            `json:"recover,omitempty"`
	State     VLANMoveState   `json:"state"`
}
type VLANMoveState struct {
	VLAN       VLAN              `json:"vlan"`
	MAC        string            `json:"mac"`
	MTU        int               `json:"mtu"`
	Queue      int               `json:"queue"`
	Addresses  []string          `json:"addresses"`
	Broadcasts map[string]string `json:"broadcasts,omitempty"`
	Routes     []Command         `json:"routes"`
	Sysctls    []Command         `json:"sysctls"`
}
type moveLink struct {
	Name        string   `json:"ifname"`
	Parent      string   `json:"link"`
	Index       int      `json:"ifindex"`
	ParentIndex int      `json:"link_index"`
	Type        string   `json:"link_type"`
	Master      string   `json:"master"`
	Alias       string   `json:"ifalias"`
	MAC         string   `json:"address"`
	MTU         int      `json:"mtu"`
	Queue       int      `json:"txqlen"`
	Flags       []string `json:"flags"`
	Info        struct {
		Kind string `json:"info_kind"`
		Data struct {
			ID       int      `json:"id"`
			Protocol string   `json:"protocol"`
			Flags    []string `json:"flags"`
			Ingress  []any    `json:"ingress_qos"`
			Egress   []any    `json:"egress_qos"`
		} `json:"info_data"`
	} `json:"linkinfo"`
}

func readMoveLinks(run vlanMoveRunner) ([]moveLink, error) {
	out, err := run(cmd("ip", "-j", "-d", "link", "show"))
	if err != nil {
		return nil, err
	}
	var links []moveLink
	err = json.Unmarshal([]byte(out), &links)
	return links, err
}

func (e *Engine) vlanParentMovePlan(c Config) (Plan, bool, error) {
	aligned := c
	aligned.VLANs = append([]VLAN{}, c.VLANs...)
	var moves [][2]VLAN
	for i, next := range c.VLANs {
		for _, old := range e.Current.VLANs {
			if old.Name == next.Name && (old.Parent != next.Parent || old.ID != next.ID) {
				if old.VRF != next.VRF || old.Disabled != next.Disabled || old.Label != next.Label {
					return Plan{}, true, errors.New("change a VLAN ID or parent separately from changing its VRF, name or enabled state")
				}
				aligned.VLANs[i].Parent = old.Parent
				aligned.VLANs[i].ID = old.ID
				aligned.VLANs[i].AutoInterface = false
				moves = append(moves, [2]VLAN{old, next})
			}
		}
	}
	if len(moves) == 0 {
		return Plan{}, false, nil
	}
	base, err := e.planResolved(aligned)
	if err != nil {
		return base, true, err
	}
	if len(base.Steps) != 0 {
		// guardSteps deliberately protects forwarding on every apply. An unchanged
		// guard refresh does not alter the VLAN snapshot or constitute another edit.
		var protection []Step
		if guardNFT(aligned) == guardNFT(e.Current) {
			before, after, guardErr := e.guardSteps(aligned)
			if guardErr != nil {
				return base, true, guardErr
			}
			protection = append(before, after...)
		}
		for _, step := range base.Steps {
			matched := false
			for _, guard := range protection {
				if same(step, guard) {
					matched = true
					break
				}
			}
			if !matched {
				return base, true, errors.New("apply other pending network changes before changing VLAN IDs or parent cards")
			}
		}
	}
	for _, pair := range moves {
		for _, other := range c.VLANs {
			if other.Name != pair[1].Name && other.Parent == pair[1].Parent && other.ID == pair[1].ID {
				return base, true, errors.New("destination card has a duplicate configured VLAN ID")
			}
		}
		state, err := captureVLANMove(e.Run, pair[0])
		if err != nil {
			return base, true, err
		}
		for _, address := range state.Addresses {
			owned := false
			for _, a := range e.Current.Addresses {
				if a.Interface == pair[0].Name && a.CIDR == address && !a.Disabled {
					owned = true
				}
			}
			if !owned {
				return base, true, errors.New("VLAN has an unmanaged IPv4 address; use console migration")
			}
		}
		allowed := ownedVLANMoveRoutes(e.Current, pair[0].Name)
		for _, route := range state.Routes {
			if moveRouteValue(route.Args, "proto") == "245" {
				continue
			}
			if !allowed[moveRouteKey(route.Args)] {
				return base, true, errors.New("VLAN has a route outside its saved configuration; use console migration")
			}
		}
		target := state
		target.VLAN.ID = pair[1].ID
		if err = checkVLANMoveParent(e.Run, pair[1].Parent, target); err != nil {
			return base, true, err
		}
		links, err := readMoveLinks(e.Run)
		if err != nil {
			return base, true, err
		}
		targetMAC := state.MAC
		oldParentMAC, newParentMAC := "", ""
		for _, link := range links {
			if link.Name == pair[0].Parent {
				oldParentMAC = link.MAC
			}
			if link.Name == pair[1].Parent {
				newParentMAC = link.MAC
			}
		}
		// An inherited hardware MAC follows the new card. Retaining the old card's
		// MAC while that card is active can steer return frames to the old port.
		// Explicit custom VLAN MACs remain unchanged.
		if state.MAC == oldParentMAC && newParentMAC != "" {
			targetMAC = newParentMAC
		}
		queues, err := e.captureVLANMoveQueues(pair[0].Name)
		if err != nil {
			return base, true, err
		}
		op := VLANMoveOperation{SourceID: pair[0].ID, TargetID: pair[1].ID, Queues: queues, From: pair[0].Parent, To: pair[1].Parent, TargetMAC: targetMAC, Lock: filepath.Join(e.Dir, "network-migration.lock"), State: state}
		undo := op
		undo.From, undo.To = op.To, op.From
		undo.SourceID, undo.TargetID = op.TargetID, op.SourceID
		undo.TargetMAC = state.MAC
		undo.Recover = true
		base.Steps = append(base.Steps, Step{Description: fmt.Sprintf("Change VLAN %s: %s tag %d → %s tag %d; keep interface name and settings", pair[0].Name, op.From, op.SourceID, op.To, op.TargetID), Do: Command{VLANMove: &op}, Undo: Command{VLANMove: &undo}})
	}
	base.Warnings = append(base.Warnings, "Changing a VLAN ID or parent briefly interrupts its traffic and BGP sessions. The switch or peer must carry the selected VLAN tag on the destination card. An inherited MAC follows the destination card; custom VLAN MACs are retained. Interface names, IPv4 addresses, VRF, managed routes, saved QoS and firewall references are retained; BGP routes are relearned. Test connectivity before keeping the change.")
	return base, true, nil
}

func checkVLANMoveParent(run vlanMoveRunner, name string, state VLANMoveState) error {
	links, err := readMoveLinks(run)
	if err != nil {
		return err
	}
	for _, link := range links {
		if link.Parent == name && link.Info.Kind == "vlan" && link.Info.Data.ID == state.VLAN.ID && link.Name != state.VLAN.Name {
			return errors.New("destination card already has this VLAN ID")
		}
	}
	for _, link := range links {
		if link.Name == name {
			if link.Type != "ether" || link.Info.Kind != "" && link.Info.Kind != "dummy" && link.Info.Kind != "veth" {
				return errors.New("VLAN destination must be an available Ethernet network card")
			}
			if !containsFlag(link.Flags, "UP") {
				return errors.New("enable the destination network card before moving a VLAN")
			}
			if link.MTU < state.MTU {
				return errors.New("destination network card MTU is smaller than the VLAN MTU")
			}
			return nil
		}
	}
	return fmt.Errorf("destination network card %s is not available", name)
}

// Reject unmanaged/unsupported objects instead of silently losing them during
// recreation. The dashboard owns IPv4; global IPv6 requires console migration.
func captureVLANMove(run vlanMoveRunner, v VLAN) (VLANMoveState, error) {
	state := VLANMoveState{VLAN: v}
	state.VLAN.AutoInterface = false
	state.VLAN.ItemNotes = ItemNotes{}
	links, err := readMoveLinks(run)
	if err != nil {
		return state, err
	}
	var link moveLink
	for _, l := range links {
		if l.Name == v.Name {
			link = l
		}
	}
	if link.Name == "" || link.Parent != v.Parent || link.Info.Kind != "vlan" || link.Info.Data.ID != v.ID || link.Master != v.VRF {
		return state, errors.New("VLAN identity or routing context differs from the saved configuration")
	}
	if containsFlag(link.Flags, "UP") == v.Disabled {
		return state, errors.New("VLAN administrative state differs from saved settings; reconcile it before moving")
	}
	if link.Info.Data.Protocol != "802.1Q" || len(link.Info.Data.Ingress) > 0 || len(link.Info.Data.Egress) > 0 || len(link.Info.Data.Flags) != 1 || link.Info.Data.Flags[0] != "REORDER_HDR" {
		return state, errors.New("VLAN protocol, flags or QoS mappings require console migration")
	}
	for _, l := range links {
		if l.Parent == v.Name || l.ParentIndex == link.Index {
			return state, errors.New("VLAN has dependent child interfaces; move them through console maintenance")
		}
	}
	state.MTU, state.MAC, state.Queue = link.MTU, link.MAC, link.Queue
	state.VLAN.Label = link.Alias
	out, err := run(cmd("ip", "-j", "-4", "addr", "show", "dev", v.Name))
	if err != nil {
		return state, err
	}
	var addresses []struct {
		Info []struct {
			Local         string   `json:"local"`
			Prefix        int      `json:"prefixlen"`
			Label         string   `json:"label"`
			Scope         string   `json:"scope"`
			Broadcast     string   `json:"broadcast"`
			NoPrefixRoute bool     `json:"noprefixroute"`
			Flags         []string `json:"flags"`
			Valid         uint64   `json:"valid_life_time"`
			Preferred     uint64   `json:"preferred_life_time"`
		} `json:"addr_info"`
	}
	if err = json.Unmarshal([]byte(out), &addresses); err != nil {
		return state, err
	}
	for _, row := range addresses {
		for _, a := range row.Info {
			for _, ip := range protectedIPs {
				if a.Local == ip {
					return state, errors.New("a VLAN carrying management access cannot be moved from the dashboard")
				}
			}
			if a.Label != v.Name || a.Scope != "global" || a.Valid != 4294967295 || a.Preferred != 4294967295 {
				return state, errors.New("VLAN has custom or dynamic IPv4 address attributes; use console migration")
			}
			if a.NoPrefixRoute {
				return state, errors.New("VLAN address has custom prefix-route flags; use console migration")
			}
			for _, flag := range a.Flags {
				if flag != "secondary" && flag != "permanent" {
					return state, errors.New("VLAN address has unsupported flags; use console migration")
				}
			}
			cidr := fmt.Sprintf("%s/%d", a.Local, a.Prefix)
			state.Addresses = append(state.Addresses, cidr)
			if a.Broadcast != "" {
				if state.Broadcasts == nil {
					state.Broadcasts = map[string]string{}
				}
				state.Broadcasts[cidr] = a.Broadcast
			}
		}
	}
	out, err = run(cmd("ip", "-j", "-6", "addr", "show", "dev", v.Name, "scope", "global"))
	if err != nil {
		return state, err
	}
	var ipv6 []struct {
		Info []json.RawMessage `json:"addr_info"`
	}
	if err = json.Unmarshal([]byte(out), &ipv6); err != nil {
		return state, err
	}
	for _, row := range ipv6 {
		if len(row.Info) > 0 {
			return state, errors.New("global IPv6 addresses require explicit console migration")
		}
	}
	out, err = run(cmd("ip", "-j", "-6", "route", "show", "table", "all", "dev", v.Name))
	if err != nil {
		return state, err
	}
	var routes6 []map[string]any
	if err = json.Unmarshal([]byte(out), &routes6); err != nil {
		return state, err
	}
	for _, route := range routes6 {
		if fmt.Sprint(route["protocol"]) != "kernel" {
			return state, errors.New("non-connected IPv6 routes require console migration")
		}
	}
	out, err = run(cmd("ip", "-j", "-4", "route", "show", "table", "all", "dev", v.Name))
	if err != nil {
		return state, err
	}
	var routes []map[string]any
	if err = json.Unmarshal([]byte(out), &routes); err != nil {
		return state, err
	}
	for _, route := range routes {
		protocol := fmt.Sprint(route["protocol"])
		if protocol == "kernel" || protocol == "186" || protocol == "bgp" {
			continue
		}
		if protocol != "242" && protocol != "244" && protocol != "245" {
			return state, errors.New("VLAN has an unmanaged IPv4 route; use console migration")
		}
		args := []string{"ip", "-4", "route", "replace"}
		table := fmt.Sprint(route["table"])
		if table == "<nil>" {
			table = "main"
		}
		if protocol == "245" && table != "20104" && table != "20105" {
			return state, errors.New("unexpected WireOS routing table on VLAN")
		}
		destination := fmt.Sprint(route["dst"])
		args = append(args, "table", table, destination)
		if route["gateway"] != nil {
			args = append(args, "via", fmt.Sprint(route["gateway"]))
		}
		args = append(args, "dev", v.Name, "proto", protocol)
		for _, field := range [][2]string{{"metric", "metric"}, {"scope", "scope"}, {"prefsrc", "src"}} {
			if route[field[0]] != nil {
				args = append(args, field[1], fmt.Sprint(route[field[0]]))
			}
		}
		for key, value := range route {
			switch key {
			case "dst", "table", "dev", "gateway", "metric", "scope", "prefsrc", "protocol":
			case "type":
				if value != "unicast" {
					return state, errors.New("unsupported VLAN route type")
				}
			case "flags":
				flags, ok := value.([]any)
				if !ok {
					return state, errors.New("invalid VLAN route flags")
				}
				for _, flag := range flags {
					if flag == "onlink" {
						args = append(args, "onlink")
					} else if flag != "linkdown" {
						return state, errors.New("unsupported VLAN route flags")
					}
				}
			default:
				return state, fmt.Errorf("VLAN route attribute %s needs console migration", key)
			}
		}
		state.Routes = append(state.Routes, cmd(args...))
	}
	// Restore link-scoped kernel tuning after recreation, including WireOS rp_filter.
	for _, family := range []struct {
		name string
		keys []string
	}{
		{"ipv4", []string{"forwarding", "rp_filter", "send_redirects", "accept_redirects", "secure_redirects", "accept_source_route", "accept_local", "route_localnet", "proxy_arp", "arp_filter", "arp_ignore", "arp_announce", "log_martians", "src_valid_mark", "promote_secondaries"}},
		{"ipv6", []string{"disable_ipv6", "accept_ra", "forwarding", "autoconf", "accept_redirects", "accept_dad", "dad_transmits", "addr_gen_mode"}},
	} {
		for _, key := range family.keys {
			path := "net/" + family.name + "/conf/" + v.Name + "/" + key
			value, err := run(cmd("sysctl", "-n", path))
			if err != nil {
				return state, err
			}
			value = strings.TrimSpace(value)
			if _, err = strconv.Atoi(value); err != nil {
				return state, errors.New("invalid VLAN sysctl value")
			}
			state.Sysctls = append(state.Sysctls, cmd("sysctl", "-w", path+"="+value))
		}
	}
	// Address order preserves primary/secondary source-address selection.
	// Directly connected host routes must precede their gateway defaults.
	sort.Slice(state.Routes, func(i, j int) bool {
		a, b := strings.Join(state.Routes[i].Args, " "), strings.Join(state.Routes[j].Args, " ")
		av, bv := strings.Contains(a, " via "), strings.Contains(b, " via ")
		if av != bv {
			return !av
		}
		return a < b
	})
	return state, nil
}

func (op VLANMoveOperation) ids() (int, int) {
	from, to := op.SourceID, op.TargetID
	if from == 0 {
		from = op.State.VLAN.ID
	}
	if to == 0 {
		to = op.State.VLAN.ID
	}
	return from, to
}
func (op VLANMoveOperation) targetState() VLANMoveState {
	state := op.State
	_, state.VLAN.ID = op.ids()
	if op.TargetMAC != "" {
		state.MAC = op.TargetMAC
	}
	return state
}
func executeVLANMove(op VLANMoveOperation, run vlanMoveRunner) error {
	lock, err := os.OpenFile(op.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	links, err := readMoveLinks(run)
	if err != nil {
		return err
	}
	if op.Recover {
		return recoverVLANMove(op, run, links)
	}
	from, to := op.ids()
	var link moveLink
	for _, l := range links {
		if l.Name == op.State.VLAN.Name {
			link = l
		}
	}
	source := link.Parent == op.From && link.Info.Data.ID == from
	target := link.Parent == op.To && link.Info.Data.ID == to
	if !source && !target {
		return errors.New("VLAN identity changed outside this transaction")
	}
	observed := op.State.VLAN
	observed.Parent = link.Parent
	observed.ID = link.Info.Data.ID
	fresh, err := captureVLANMove(run, observed)
	if err != nil {
		return err
	}
	expected := op.State
	if target {
		expected = op.targetState()
	}
	fresh.VLAN.Parent = expected.VLAN.Parent
	if !reflect.DeepEqual(fresh, expected) {
		return errors.New("VLAN addresses, routes or settings changed; refresh before changing its ID or parent")
	}
	if err = op.checkQueues(run, false); err != nil {
		return err
	}
	if target {
		return nil
	}
	targetState := op.targetState()
	if err = checkVLANMoveParent(run, op.To, targetState); err != nil {
		return err
	}
	if _, err = run(cmd("ip", "link", "delete", "dev", observed.Name)); err != nil {
		return err
	}
	if err = restoreMovedVLAN(run, targetState, op.To); err == nil {
		err = op.restoreQueues(run)
	}
	if err == nil {
		return nil
	}
	originalError := err
	if _, exists := run(cmd("ip", "link", "show", "dev", observed.Name)); exists == nil {
		if _, err = run(cmd("ip", "link", "delete", "dev", observed.Name)); err != nil {
			return fmt.Errorf("VLAN move failed: %v; cleanup: %w", originalError, err)
		}
	}
	if err = restoreMovedVLAN(run, op.State, op.From); err == nil {
		err = op.restoreQueues(run)
	}
	if err != nil {
		return fmt.Errorf("VLAN move failed: %v; original parent restoration failed: %w", originalError, err)
	}
	return fmt.Errorf("VLAN move failed and original parent was restored: %w", originalError)
}
func recoverVLANMove(op VLANMoveOperation, run vlanMoveRunner, links []moveLink) error {
	from, to := op.ids()
	desired := op.targetState()
	var link *moveLink
	for i := range links {
		if links[i].Name == op.State.VLAN.Name {
			link = &links[i]
		}
	}
	if err := checkVLANMoveParent(run, op.To, desired); err != nil {
		return err
	}
	if link != nil {
		if !(link.Parent == op.From && link.Info.Data.ID == from || link.Parent == op.To && link.Info.Data.ID == to) {
			return errors.New("VLAN recovery found an unexpected parent or tag")
		}
		if link.Master != "" && link.Master != op.State.VLAN.VRF {
			return errors.New("VLAN recovery found an unmanaged master")
		}
		observed := op.State.VLAN
		observed.Parent = link.Parent
		observed.ID = link.Info.Data.ID
		observed.Disabled = !containsFlag(link.Flags, "UP")
		observed.VRF = link.Master
		actual, err := captureVLANMove(run, observed)
		if err != nil {
			return err
		}
		actual.VLAN.Parent = desired.VLAN.Parent
		if link.Parent == op.To && reflect.DeepEqual(actual, desired) {
			// A failed migration may already have fully restored the original
			// link. Leave complete queues intact instead of replacing live bands.
			if err = op.checkQueues(run, false); err == nil {
				return nil
			}
			if err = op.checkQueues(run, true); err != nil {
				return err
			}
			return op.restoreQueues(run)
		}
		addresses := map[string]bool{}
		for _, a := range op.State.Addresses {
			addresses[a] = true
		}
		for _, a := range actual.Addresses {
			if !addresses[a] || actual.Broadcasts[a] != op.State.Broadcasts[a] {
				return errors.New("VLAN recovery found an unmanaged address")
			}
		}
		routes := map[string]bool{}
		for _, r := range op.State.Routes {
			routes[strings.Join(r.Args, " ")] = true
		}
		for _, r := range actual.Routes {
			if !routes[strings.Join(r.Args, " ")] {
				return errors.New("VLAN recovery found an unmanaged route")
			}
		}
		if err = op.checkQueues(run, true); err != nil {
			return err
		}
		if _, err = run(cmd("ip", "link", "delete", "dev", link.Name)); err != nil {
			return err
		}
	}
	if err := restoreMovedVLAN(run, desired, op.To); err != nil {
		return err
	}
	return op.restoreQueues(run)
}
func restoreMovedVLAN(run vlanMoveRunner, state VLANMoveState, parent string) error {
	v := state.VLAN
	commands := []Command{cmd("ip", "link", "add", "link", parent, "name", v.Name, "type", "vlan", "id", strconv.Itoa(v.ID)), cmd("ip", "link", "set", "dev", v.Name, "address", state.MAC, "mtu", strconv.Itoa(state.MTU), "txqueuelen", strconv.Itoa(state.Queue)), cmd("ip", "link", "set", "dev", v.Name, "alias", v.Label)}
	if v.VRF != "" {
		commands = append(commands, cmd("ip", "link", "set", "dev", v.Name, "master", v.VRF))
	}
	// Apply IPv6 generation policy before bringing the recreated link up.
	commands = append(commands, state.Sysctls...)
	for _, address := range state.Addresses {
		args := []string{"ip", "addr", "add", address, "dev", v.Name}
		if broadcast := state.Broadcasts[address]; broadcast != "" {
			args = append(args, "broadcast", broadcast)
		}
		commands = append(commands, cmd(args...))
	}
	if !v.Disabled {
		commands = append(commands, cmd("ip", "link", "set", "dev", v.Name, "up"))
	}
	commands = append(commands, state.Routes...)
	for _, command := range commands {
		if _, err := run(command); err != nil {
			return err
		}
	}
	return nil
}

func moveRouteValue(args []string, key string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key {
			return args[i+1]
		}
	}
	return ""
}
func moveRouteKey(args []string) string {
	table := moveRouteValue(args, "table")
	if table == "main" || table == "" {
		table = "254"
	}
	dst := ""
	for i := 0; i+2 < len(args); i++ {
		if args[i] == "table" {
			dst = args[i+2]
			break
		}
	}
	if dst == "default" {
		dst = "0.0.0.0/0"
	}
	if address, err := netip.ParseAddr(dst); err == nil {
		dst = address.String() + "/32"
	}
	metric := moveRouteValue(args, "metric")
	if metric == "" {
		metric = "0"
	}
	return strings.Join([]string{table, dst, moveRouteValue(args, "via"), moveRouteValue(args, "dev"), metric, moveRouteValue(args, "proto")}, "|")
}
func ownedVLANMoveRoutes(c Config, name string) map[string]bool {
	allowed := map[string]bool{}
	for _, r := range c.Routes {
		if !r.Disabled && r.Interface == name {
			table := 254
			if v, ok := configuredVRF(c, r.VRF); ok {
				table = v.Table
			}
			args := []string{"ip", "route", "replace", "table", strconv.Itoa(table), r.Destination, "via", r.Gateway, "dev", name, "metric", strconv.Itoa(r.Metric), "proto", "242"}
			allowed[moveRouteKey(args)] = true
		}
	}
	for _, t := range allPolicyTables(c) {
		if t.Interface == name {
			for _, r := range tableRoutes(t) {
				allowed[moveRouteKey(r.command("replace").Args)] = true
			}
		}
	}
	routes, _ := clientOwnedObjects(c)
	for _, r := range routes {
		if r.Interface == name {
			allowed[moveRouteKey(r.command("replace").Args)] = true
		}
	}
	return allowed
}

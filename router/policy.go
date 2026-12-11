package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type PolicyTable struct {
	AutoInterface bool `json:"autoInterface,omitempty"`
	Force         bool `json:"force,omitempty"`
	NextHop       bool `json:"-"`
	ItemNotes

	ID        int    `json:"id"`
	Name      string `json:"name"`
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
	Metric    int    `json:"metric"`
	Disabled  bool   `json:"disabled,omitempty"`
}
type PolicyRule struct {
	Ingresses []string `json:"ingresses,omitempty"`
	NextHop   bool     `json:"-"`
	TransportMatch
	ASNMatch
	VRF          string   `json:"vrf,omitempty"`
	Name         string   `json:"name"`
	TableID      int      `json:"tableId"`
	Source       string   `json:"source,omitempty"` // Legacy single-subnet configurations.
	Sources      []string `json:"sources,omitempty"`
	Ingress      string   `json:"ingress"`
	Destinations []string `json:"destinations"`
	Priority     int      `json:"priority"`
	Disabled     bool     `json:"disabled,omitempty"`
}

const policyTableName = "natdeck_policy"

func policyMark(id int) string { return fmt.Sprintf("0x%08x", 0x4e440000|uint32(id)) }
func policySources(r PolicyRule) []string {
	if r.Sources != nil {
		return r.Sources
	}
	if r.Source != "" {
		return []string{r.Source}
	}
	return nil
}
func activePolicy(c Config) []PolicyRule {
	tables := map[int]bool{}
	for _, t := range allPolicyTables(c) {
		tables[t.ID] = !effectivePolicyTable(c, t).Disabled
	}
	active := []PolicyRule{}
	for _, r := range allPolicyRules(c) {
		r = policyActiveIngresses(c, r)
		if !r.Disabled && ((r.VRF != "" && !r.NextHop) || tables[r.TableID]) && len(enabledIngressNames(c, r.Ingress, r.Ingresses)) > 0 {
			if r.VRF != "" {
				if _, err := vrfPolicyReturns(c, r); err != nil {
					continue
				}
			}
			active = append(active, r)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Priority < active[j].Priority })
	return active
}
func forwardingWanted(c Config) bool {
	if len(destinationNATTargets(c)) > 0 {
		return true
	}
	for _, r := range c.SourceNATRules {
		if !r.Disabled {
			return true
		}
	}
	return c.NAT.Enabled || c.NAT.FirewallManaged || c.ForwardingManaged || policyForwardingIntent(c) || len(c.VRFClients) > 0 || len(c.RoutingRules) > 0
}
func validatePolicy(c Config) error {
	if len(c.PolicyTables) > 256 || len(allPolicyRules(c)) > 64 {
		return errors.New("policy routing supports up to 256 tables and 64 policy rules")
	}
	tables := map[int]PolicyTable{}
	names := map[string]bool{}
	for _, t := range c.PolicyTables {
		if t.ID < 100 || t.ID > 19999 || t.ID == 253 || t.ID == 254 || t.ID == 255 {
			return errors.New("policy table ID must be 100ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“19999, excluding reserved IDs 253ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“255")
		}
		if _, ok := tables[t.ID]; ok {
			return errors.New("duplicate policy table ID")
		}
		if strings.TrimSpace(t.Name) == "" || !validVLANLabel(t.Name) || names[t.Name] {
			return errors.New("policy tables require unique single-line names of up to 64 characters")
		}
		if (!ipv4(t.Gateway) && !(t.AutoInterface && t.Gateway == "")) || !validIface(t.Interface) || t.Metric < 1 || t.Metric > 65535 {
			return errors.New("policy table requires a unicast gateway, interface and metric 1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“65535")
		}
		names[t.Name] = true
		tables[t.ID] = t
	}
	names = map[string]bool{}
	priorities := map[int]bool{}
	total, totalSources := 0, 0
	for _, r := range allPolicyRules(c) {
		t, ok := tables[r.TableID]
		if r.NextHop {
			for _, derived := range allPolicyTables(c) {
				if derived.NextHop && derived.ID == r.TableID {
					t = derived
					ok = true
					break
				}
			}
		}
		if err := validateTransportMatch(r.TransportMatch); err != nil {
			return fmt.Errorf("policy rule %q: %w", r.Name, err)
		}
		if err := validateASNMatch(r.ASNMatch); err != nil {
			return err
		}
		if r.VRF != "" {
			if _, exists := configuredVRF(c, r.VRF); !exists || (r.TableID != 0 && !r.NextHop) {
				return errors.New("policy rule must select either an existing VRF or a policy table")
			}
			ok = true
			if len(r.Ingresses) > 0 {
				for _, name := range r.Ingresses {
					if _, master := configuredVRF(c, name); master || interfaceRoutingVRF(c, name) != "" {
						return errors.New("multiple client ingress interfaces must be in the main routing context")
					}
				}
			}
		}
		if !ok {
			return errors.New("every policy rule must select an existing routing table")
		}
		if strings.TrimSpace(r.Name) == "" || !validVLANLabel(r.Name) || names[r.Name] {
			return errors.New("policy rules require unique single-line names of up to 64 characters")
		}
		names[r.Name] = true
		if r.Sources != nil && r.Source != "" {
			return errors.New("use either source or sources for a policy rule, not both")
		}
		sources := policySources(r)
		if len(sources) == 0 || len(sources) > 8192 || !validIngressNames(r.Ingress, r.Ingresses) {
			return errors.New("policy rule requires 1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“8192 client source subnets and an ingress interface")
		}
		seenSources := map[string]bool{}
		for _, source := range sources {
			if !prefix(source, false) || seenSources[source] {
				return errors.New("policy sources must be unique canonical IPv4 subnets")
			}
			if source == "0.0.0.0/0" && containsIngress(r.Ingress, r.Ingresses, t.Interface) {
				return errors.New("shared-interface policy routing requires explicit client source subnets")
			}
			seenSources[source] = true
		}
		totalSources += len(sources)
		if r.VRF != "" {
			if _, err := vrfPolicyReturns(policyReturnValidationRule(c, r), r); err != nil && !errors.Is(err, errClientReturnUnavailable) {
				return err
			}
		}
		if r.Priority < 1 || r.Priority > 65535 || priorities[r.Priority] {
			return errors.New("policy rule priorities must be unique and between 1 and 65535")
		}
		priorities[r.Priority] = true
		if len(r.Destinations) == 0 || len(r.Destinations) > 8192 {
			return errors.New("policy rule requires 1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“8192 destination subnets")
		}
		seen := map[string]bool{}
		for _, d := range r.Destinations {
			if !prefix(d, false) || seen[d] {
				return errors.New("policy destinations must be unique canonical IPv4 subnets")
			}
			seen[d] = true
		}
		total += len(r.Destinations)
	}
	if total > 32768 {
		return errors.New("policy routing supports at most 32768 destination subnets in total")
	}
	if totalSources > 32768 {
		return errors.New("policy routing supports at most 32768 client source subnets in total")
	}
	active := activePolicy(c)
	if len(active) > 0 && c.NAT.Enabled && c.NAT.FlowOffload {
		return errors.New("disable software flow offload before enabling policy routing")
	}
	return nil
}
func policyNFT(c Config) string {
	rules := activePolicy(c)
	if len(rules) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("table inet natdeck_policy {\n comment \"Managed by Natdeck\"\n")
	for i, r := range rules {
		fmt.Fprintf(&b, " set sources_%d { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n", i, strings.Join(policyMatchSources(c, r), ", "))
		fmt.Fprintf(&b, " set destinations_%d { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n", i, strings.Join(r.Destinations, ", "))
	}
	b.WriteString(" chain select_table { type filter hook prerouting priority mangle; policy accept;\n  meta nfproto != ipv4 return\n  fib daddr type local return\n  ip daddr { 111.1.1.30, 111.1.1.254 } return\n  meta mark != 0 return\n")
	for i, r := range rules {
		fmt.Fprintf(&b, "  %s ip saddr @sources_%d ip daddr @destinations_%d%s%s counter meta mark set %s return\n", ingressMatchNFT(c, r.Ingress, r.Ingresses), i, i, subnetExclusionsNFT(r.ASNMatch), transportNFT(r.TransportMatch, false), policyRuleMark(c, r))
	}
	b.WriteString(" }\n}\n")
	return b.String()
}

type policyRoute struct {
	Table                           int
	Destination, Gateway, Interface string
	Metric                          int
}

func tableRoutes(t PolicyTable) []policyRoute {
	if t.Disabled {
		return nil
	}
	return []policyRoute{{t.ID, t.Gateway + "/32", "", t.Interface, 0}, {t.ID, "0.0.0.0/0", t.Gateway, t.Interface, t.Metric}}
}
func (r policyRoute) key() string { return fmt.Sprintf("%d/%s/%d", r.Table, r.Destination, r.Metric) }
func (r policyRoute) command(verb string) Command {
	a := []string{"ip", "-4", "route", verb, "table", strconv.Itoa(r.Table), r.Destination}
	if r.Gateway != "" {
		a = append(a, "via", r.Gateway)
	}
	a = append(a, "dev", r.Interface, "proto", "242")
	if r.Gateway == "" {
		a = append(a, "scope", "link")
	} else {
		a = append(a, "metric", strconv.Itoa(r.Metric))
	}
	return cmd(a...)
}
func policyRuleCommand(verb string, id int) Command {
	return cmd("ip", "-4", "rule", verb, "priority", strconv.Itoa(10000+id), "fwmark", policyMark(id)+"/0xffffffff", "table", strconv.Itoa(id), "protocol", "242")
}
func jsonNumber(v any) uint64 {
	s := fmt.Sprint(v)
	base := 10
	if strings.HasPrefix(s, "0x") {
		base = 0
	}
	n, _ := strconv.ParseUint(s, base, 64)
	return n
}
func matchesPolicyRule(r map[string]any, id int) bool {
	if jsonNumber(r["priority"]) != uint64(10000+id) || jsonNumber(r["table"]) != uint64(id) || jsonNumber(r["fwmark"]) != uint64(0x4e440000|id) || jsonNumber(r["protocol"]) != 242 {
		return false
	}
	if v, ok := r["fwmask"]; ok && jsonNumber(v) != 0xffffffff {
		return false
	}
	if v, ok := r["src"]; ok && v != "all" && v != "0.0.0.0/0" {
		return false
	}
	for k := range r {
		switch k {
		case "priority", "table", "fwmark", "fwmask", "protocol", "src":
		default:
			return false
		}
	}
	return true
}
func (e *Engine) policyGatewayReachable(t PolicyTable, c Config) error {
	gateway, _ := netip.ParseAddr(t.Gateway)
	all := []Address{}
	out, err := e.Run(cmd("ip", "-j", "-4", "addr", "show", "dev", t.Interface))
	if err == nil {
		var links []struct {
			Info []struct {
				Local  string `json:"local"`
				Prefix int    `json:"prefixlen"`
			} `json:"addr_info"`
		}
		if err = json.Unmarshal([]byte(out), &links); err != nil {
			return err
		}
		for _, l := range links {
			for _, a := range l.Info {
				address := Address{Interface: t.Interface, CIDR: fmt.Sprintf("%s/%d", a.Local, a.Prefix)}
				if has(e.Current.Addresses, address) && !has(c.Addresses, address) {
					continue
				}
				all = append(all, address)
			}
		}
	} else {
		planned := false
		for _, v := range c.VLANs {
			if v.Name == t.Interface {
				planned = true
			}
		}
		if !planned {
			return fmt.Errorf("policy egress %s: %w", t.Interface, err)
		}
	}
	for _, a := range c.Addresses {
		if !a.Disabled && a.Interface == t.Interface {
			all = append(all, a)
		}
	}
	for _, a := range all {
		p, err := netip.ParsePrefix(a.CIDR)
		if err == nil && p.Addr() == gateway {
			return fmt.Errorf("policy gateway %s is a router address", t.Gateway)
		}
	}
	for _, a := range all {
		p, err := netip.ParsePrefix(a.CIDR)
		if err == nil && p.Contains(gateway) {
			return nil
		}
	}
	return fmt.Errorf("policy gateway %s needs a directly connected IPv4 subnet on %s", t.Gateway, t.Interface)
}

// Reconcile only exact resources from the saved tables. Never flush a table or
// adopt unrelated route/rule state. Missing owned objects are repaired at boot.
func (e *Engine) policySteps(c Config) (before, after []Step, err error) {
	if len(c.PolicyTables) == 0 && len(e.Current.PolicyTables) == 0 && len(allPolicyRules(c)) == 0 && len(allPolicyRules(e.Current)) == 0 {
		return
	}
	oldTables := map[int]PolicyTable{}
	newTables := map[int]PolicyTable{}
	ids := map[int]bool{}
	oldConfig := e.Current
	if e.restorePolicyOwner != nil {
		oldConfig.SourceNATRules = e.restorePolicyOwner.SourceNATRules
	}
	for _, t := range allPolicyTables(oldConfig) {
		oldTables[t.ID] = t
		ids[t.ID] = true
	}
	for _, t := range allPolicyTables(c) {
		t = effectivePolicyTable(c, t)
		newTables[t.ID] = t
		ids[t.ID] = true
		if !t.Disabled {
			if err = e.policyGatewayReachable(t, c); err != nil {
				return
			}
		}
	}
	ordered := []int{}
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Ints(ordered)
	out, err := e.Run(cmd("ip", "-j", "-4", "rule", "show"))
	if err != nil {
		return nil, nil, err
	}
	var rules []map[string]any
	if err = json.Unmarshal([]byte(out), &rules); err != nil {
		return nil, nil, err
	}
	for _, id := range ordered {
		old, wasOwned := oldTables[id]
		next, exists := newTables[id]
		want := exists && !next.Disabled
		oldRoutes := map[string]policyRoute{}
		if wasOwned {
			for _, r := range tableRoutes(old) {
				oldRoutes[r.key()] = r
			}
		}
		nextRoutes := []policyRoute{}
		if exists {
			nextRoutes = tableRoutes(next)
		}
		runtime := map[string]policyRoute{}
		raw, readErr := e.Run(cmd("ip", "-j", "-4", "route", "show", "table", strconv.Itoa(id)))
		if readErr != nil && !strings.Contains(readErr.Error(), "FIB table does not exist") {
			return nil, nil, readErr
		}
		if readErr == nil {
			var rawRoutes []map[string]any
			if err = json.Unmarshal([]byte(raw), &rawRoutes); err != nil {
				return
			}
			for _, fields := range rawRoutes {
				for key, value := range fields {
					switch key {
					case "dst", "gateway", "dev", "metric", "protocol", "scope", "type":
					case "table":
						if jsonNumber(value) != uint64(id) {
							return nil, nil, fmt.Errorf("route table %d has unexpected table metadata", id)
						}
					case "flags":
						flags, ok := value.([]any)
						if !ok {
							return nil, nil, errors.New("invalid route flags")
						}
						for _, flag := range flags {
							if flag != "linkdown" {
								return nil, nil, fmt.Errorf("routing table %d has modified route flags", id)
							}
						}
					default:
						return nil, nil, fmt.Errorf("routing table %d contains unsupported route attribute %s; reconcile it first", id, key)
					}
				}
			}
			var routes []struct {
				Destination string `json:"dst"`
				Gateway     string `json:"gateway"`
				Interface   string `json:"dev"`
				Metric      int    `json:"metric"`
				Protocol    any    `json:"protocol"`
				Scope       string `json:"scope"`
				Type        string `json:"type"`
				Prefsrc     string `json:"prefsrc"`
				Multipath   []any  `json:"nexthops"`
			}
			if err = json.Unmarshal([]byte(raw), &routes); err != nil {
				return
			}
			for _, r := range routes {
				dst := r.Destination
				if dst == "default" {
					dst = "0.0.0.0/0"
				}
				if !strings.Contains(dst, "/") {
					dst += "/32"
				}
				actual := policyRoute{id, dst, r.Gateway, r.Interface, r.Metric}
				owned, ok := oldRoutes[actual.key()]
				if !ok || owned != actual || fmt.Sprint(r.Protocol) != "242" || r.Prefsrc != "" || len(r.Multipath) > 0 || (r.Type != "" && r.Type != "unicast") || (r.Gateway == "" && r.Scope != "link") || (r.Gateway != "" && r.Scope != "" && r.Scope != "global") {
					return nil, nil, fmt.Errorf("routing table %d contains an unmanaged or modified route; choose an unused table or reconcile it first", id)
				}
				runtime[actual.key()] = actual
			}
		}
		rulePresent := false
		for _, r := range rules {
			// The owned main-table preference intentionally covers native marks.
			// It is a preceding lookup, not a competing owner of this table.
			if e.ownsSpecificRouteRule(r) || e.ownsNativeRoutingRule(r) {
				continue
			}
			mark, hasMark := r["fwmark"]
			mask := uint64(0xffffffff)
			if m, ok := r["fwmask"]; ok {
				mask = jsonNumber(m)
			}
			desired := next
			if !exists {
				desired = old
			}
			expectedMark := jsonNumber(policyTableMark(desired))
			overlap := hasMark && (jsonNumber(mark)&mask) == (expectedMark&mask)
			relevant := jsonNumber(r["table"]) == uint64(id) || overlap || (jsonNumber(r["priority"]) == uint64(policyTablePriority(desired)) && ((!desired.NextHop && !desired.Force) || !hasMark))
			if !relevant {
				continue
			}
			if !wasOwned || old.Disabled || !matchesPolicyTableRule(r, old) || rulePresent {
				return nil, nil, fmt.Errorf("routing table %d conflicts with an existing policy rule or packet mark", id)
			}
			rulePresent = true
		}
		desiredKeys := map[string]bool{}
		for _, r := range nextRoutes {
			desiredKeys[r.key()] = true
			previous, found := runtime[r.key()]
			if found && previous == r {
				continue
			}
			verb := "add"
			undo := r.command("del")
			if found {
				verb = "replace"
				undo = previous.command("replace")
			}
			before = append(before, Step{Description: fmt.Sprintf("Set route %s in table %d (%s)", r.Destination, id, next.Name), Do: r.command(verb), Undo: undo})
		}
		modeChanged := wasOwned && exists && old.Force != next.Force
		if want && (!rulePresent || modeChanged) {
			before = append(before, Step{Description: fmt.Sprintf("Select table %d for its policy mark", id), Do: policyTableRuleCommand("add", next), Undo: policyTableRuleCommand("del", next)})
		}
		if rulePresent && (!want || modeChanged) {
			after = append(after, Step{Description: fmt.Sprintf("Remove policy selector for table %d", id), Do: policyTableRuleCommand("del", old), Undo: policyTableRuleCommand("add", old)})
		}
		// Delete obsolete defaults before their gateway link routes; rollback reverses.
		obsolete := []policyRoute{}
		for k, r := range runtime {
			if !desiredKeys[k] {
				obsolete = append(obsolete, r)
			}
		}
		sort.Slice(obsolete, func(i, j int) bool { return obsolete[i].Gateway > obsolete[j].Gateway })
		for _, r := range obsolete {
			after = append(after, Step{Description: fmt.Sprintf("Remove route %s from table %d", r.Destination, id), Do: r.command("del"), Undo: r.command("add")})
		}
	}
	nft := policyNFT(c)
	vrfSteps, vrfErr := e.vrfPolicySteps(c)
	if vrfErr != nil {
		return nil, nil, vrfErr
	}
	before = append(before, vrfSteps...)
	oldNFT, readErr := e.Run(cmd("nft", "list", "table", "inet", policyTableName))
	present := readErr == nil
	if present && !strings.Contains(oldNFT, "Managed by Natdeck") {
		return nil, nil, errors.New("nftables policy table belongs to another owner")
	}
	if !present {
		if _, err = e.Run(cmd("nft", "list", "tables")); err != nil {
			return
		}
	}
	changed := !sameWithoutItemNotes(c.PolicyRules, e.Current.PolicyRules) || !sameWithoutItemNotes(c.PolicyTables, e.Current.PolicyTables) || nft != policyNFT(e.Current) || ((nft != "") != present)
	if changed && (present || nft != "") {
		batch := nft
		if present {
			batch = "delete table inet " + policyTableName + "\n" + batch
		}
		if _, err = e.Run(Command{Args: []string{"nft", "--check", "-f", "-"}, Input: batch}); err != nil {
			return nil, nil, fmt.Errorf("policy rules validation: %w", err)
		}
		undo := ""
		if nft != "" {
			undo = "delete table inet " + policyTableName + "\n"
		}
		if present {
			undo += oldNFT
		}
		before = append(before, Step{Description: "Replace destination-subnet policy rules", Do: Command{Args: []string{"nft", "-f", "-"}, Input: batch}, Undo: Command{Args: []string{"nft", "-f", "-"}, Input: undo}})
	}
	return
}

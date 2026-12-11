package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type DestinationNATRule struct {
	ASNMatch
	TransportMatch
	Name         string   `json:"name"`
	Ingress      []string `json:"ingress,omitempty"`
	AnyIngress   bool     `json:"anyIngress,omitempty"`
	Sources      []string `json:"sources,omitempty"`
	Destinations []string `json:"destinations,omitempty"`
	ToAddress    string   `json:"toAddress"`
	ToPort       int      `json:"toPort,omitempty"`
	ReturnVRF    string   `json:"returnVRF,omitempty"`
	Disabled     bool     `json:"disabled,omitempty"`
}

const destinationNATTable = "natdeck_dnat"
const destinationNATOwner = "Managed by Natdeck destination NAT"

func configuredNFT(c Config) string {
	out := nftRules(c.NAT)
	if out != "" && len(destinationNATTargets(c)) > 0 {
		out = strings.Replace(out, "policy drop;", "policy drop;\n  meta nfproto ipv4 ct status dnat ct mark & 0xffff0000 == 0x4e460000 counter accept\n", 1)
	}
	return out
}
func destinationNATResolved(c Config) []DestinationNATRule {
	out := append([]DestinationNATRule(nil), c.DestinationNATRules...)
	for i := range out {
		r := &out[i]
		if len(r.SourceAddressLists) > 0 {
			r.Sources = mergeAddressSubnets(r.SourceStaticSubnets, addressListSubnets(c, r.SourceAddressLists))
		}
		if len(r.DestinationAddressLists) > 0 {
			r.Destinations = mergeAddressSubnets(r.DestinationStaticSubnets, addressListSubnets(c, r.DestinationAddressLists))
		}
		r.ASNMatch = resolvedMatchExclusions(c, r.ASNMatch)
	}
	return out
}
func destinationNATReturnTable(c Config, r DestinationNATRule, iface string) int {
	vrf := r.ReturnVRF
	if vrf == "" {
		vrf = interfaceRoutingVRF(c, iface)
	}
	if vrf == "" {
		return 254
	}
	v, ok := configuredVRF(c, vrf)
	if !ok {
		return 0
	}
	return v.Table
}
func destinationNATGroups(c Config, r DestinationNATRule) map[int][]string {
	out := map[int][]string{}
	if r.Disabled || len(r.Destinations) == 0 || (len(r.Sources) == 0 && len(r.SourceAddressLists) > 0) {
		return out
	}
	if r.AnyIngress {
		table := destinationNATReturnTable(c, r, "")
		if table == 0 {
			return out
		}
		out[table] = nil
		if r.ReturnVRF == "" {
			for _, iface := range vrfMemberNames(c) {
				if interfaceAvailable(c, iface) {
					id := destinationNATReturnTable(c, r, iface)
					if id > 0 && id != 254 {
						out[id] = append(out[id], iface)
					}
				}
			}
		}
		return out
	}
	for _, iface := range r.Ingress {
		if interfaceAvailable(c, iface) {
			table := destinationNATReturnTable(c, r, iface)
			if table > 0 {
				out[table] = append(out[table], iface)
			}
		}
	}
	return out
}
func destinationNATTargets(c Config) map[int]bool {
	out := map[int]bool{}
	for _, r := range destinationNATResolved(c) {
		for table := range destinationNATGroups(c, r) {
			out[table] = true
		}
	}
	return out
}
func validateDestinationNAT(c Config) error {
	if len(c.DestinationNATRules) > 128 {
		return errors.New("at most 128 Destination NAT rules")
	}
	names := map[string]bool{}
	resolved := destinationNATResolved(c)
	for i, r := range c.DestinationNATRules {
		if r.Name == "" || strings.TrimSpace(r.Name) != r.Name || !validVLANLabel(r.Name) || names[r.Name] {
			return errors.New("Destination NAT needs a unique rule name of at most 64 characters")
		}
		names[r.Name] = true
		if (r.AnyIngress && len(r.Ingress) > 0) || (!r.AnyIngress && (len(r.Ingress) == 0 || len(r.Ingress) > 64)) {
			return errors.New("Destination NAT must use any-interface matching or 1Ã¢â‚¬â€œ64 explicit interfaces")
		}
		seen := map[string]bool{}
		for _, iface := range r.Ingress {
			if !validIface(iface) || iface == "lo" || seen[iface] {
				return errors.New("Destination NAT incoming interfaces must be unique network interfaces")
			}
			seen[iface] = true
		}
		target, err := netip.ParseAddr(r.ToAddress)
		if err != nil || !target.Is4() || !target.IsGlobalUnicast() {
			return errors.New("Destination NAT target must be a unicast IPv4 address")
		}
		for _, ip := range protectedIPs {
			if r.ToAddress == ip {
				return errors.New("Destination NAT cannot redirect to a protected management address")
			}
		}
		if r.ReturnVRF != "" {
			if _, ok := configuredVRF(c, r.ReturnVRF); !ok {
				return errors.New("Destination NAT reply VRF must exist")
			}
		}
		if len(r.SourceASNs)+len(r.DestinationASNs) > 0 {
			return errors.New("Destination NAT supports static subnets and address lists; select resolved lists for ASN matches")
		}
		if err = validateTransportMatch(r.TransportMatch); err != nil {
			return err
		}
		p, _ := transportProtocol(r.Protocol)
		if r.ToPort < 0 || r.ToPort > 65535 || (r.ToPort > 0 && !transportHasPorts(p)) {
			return errors.New("translated port requires TCP, UDP or SCTP and must be 1Ã¢â‚¬â€œ65535")
		}
		if len(r.Destinations) == 0 && len(r.DestinationAddressLists) == 0 {
			return errors.New("Destination NAT requires original destination IPv4 subnets or an address list")
		}
		for _, rows := range [][]string{r.Sources, r.Destinations} {
			if len(rows) > 8192 {
				return errors.New("Destination NAT supports at most 8192 subnets per side")
			}
			seen := map[string]bool{}
			for _, s := range rows {
				if !prefix(s, false) || seen[s] {
					return errors.New("Destination NAT subnets must be unique canonical IPv4 CIDRs")
				}
				seen[s] = true
			}
		}
		if err = validateSubnetExclusions(resolved[i].ASNMatch); err != nil {
			return err
		}
		// Avoid redirecting SSH or the dashboard on a protected management IP.
		for _, d := range resolved[i].Destinations {
			network, _ := netip.ParsePrefix(d)
			for _, ip := range protectedIPs {
				if network.Contains(netip.MustParseAddr(ip)) && (p == "" || strings.Contains(p, "tcp")) {
					ports, _ := transportPorts(r.DestinationPorts)
					if natPortMatches(ports, 22) || natPortMatches(ports, 9443) {
						return errors.New("Destination NAT match includes protected SSH/dashboard traffic; narrow the original destination or TCP ports")
					}
				}
			}
		}
		if !r.Disabled && c.NAT.FlowOffload {
			return errors.New("disable software flow offload before enabling Destination NAT")
		}
	}
	return nil
}
func destinationNATNFT(c Config) string {
	if len(destinationNATTargets(c)) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s {\n comment %q\n chain restore_reply {\n  type filter hook prerouting priority -160; policy accept;\n  ct status dnat ct mark & 0xffff0000 == 0x4e460000 ct direction reply meta mark set ct mark\n  ct status dnat ct mark & 0xffff0000 == 0x4e460000 ct direction original meta mark set 0x4e470000\n }\n chain prerouting {\n  type nat hook prerouting priority dstnat - 1; policy accept;\n", destinationNATTable, destinationNATOwner)
	var helpers strings.Builder
	for index, r := range destinationNATResolved(c) {
		groups := destinationNATGroups(c, r)
		ids := []int{}
		for id := range groups {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		if r.AnyIngress {
			if len(ids) == 0 {
				continue
			}
			source := ""
			if len(r.Sources) > 0 {
				source = " ip saddr { " + strings.Join(r.Sources, ", ") + " }"
			}
			target := r.ToAddress
			if r.ToPort > 0 {
				target += ":" + strconv.Itoa(r.ToPort)
			}
			fmt.Fprintf(&b, " %s ip daddr { %s }%s%s counter jump translate_%d comment %q\n", source, strings.Join(r.Destinations, ", "), subnetExclusionsNFT(r.ASNMatch), transportNFT(r.TransportMatch, false), index, r.Name)
			defaultTable := destinationNATReturnTable(c, r, "")
			fmt.Fprintf(&helpers, " chain translate_%d {\n  ct mark set 0x%08x\n", index, 0x4e460000|defaultTable)
			if r.ReturnVRF == "" {
				for _, id := range ids {
					if id == defaultTable {
						continue
					}
					ifaces := []string{}
					for _, iface := range groups[id] {
						ifaces = append(ifaces, strconv.Quote(iface))
					}
					if len(ifaces) > 0 {
						fmt.Fprintf(&helpers, "  iifname { %s } ct mark set 0x%08x\n", strings.Join(ifaces, ", "), 0x4e460000|id)
					}
				}
			}
			fmt.Fprintf(&helpers, " %s\n %s meta mark set 0x4e470000 dnat to %s\n }\n", destinationNATLabelSet(c.DestinationNATRules[index]), transportNFT(TransportMatch{Protocol: r.Protocol}, false), target)
			continue
		}
		for _, id := range ids {
			ifaces := []string{}
			for _, v := range groups[id] {
				ifaces = append(ifaces, strconv.Quote(v))
			}
			source := ""
			if len(r.Sources) > 0 {
				source = " ip saddr { " + strings.Join(r.Sources, ", ") + " }"
			}
			target := r.ToAddress
			if r.ToPort > 0 {
				target += ":" + strconv.Itoa(r.ToPort)
			}
			fmt.Fprintf(&b, "  iifname { %s }%s ip daddr { %s }%s%s counter ct mark set 0x%08x %s meta mark set 0x4e470000 dnat to %s comment %q\n", strings.Join(ifaces, ", "), source, strings.Join(r.Destinations, ", "), subnetExclusionsNFT(r.ASNMatch), transportNFT(r.TransportMatch, false), 0x4e460000|id, destinationNATLabelSet(c.DestinationNATRules[index]), target, r.Name)
		}
	}
	b.WriteString(" }\n")
	b.WriteString(helpers.String())
	b.WriteString("}\n")
	return b.String()
}
func destinationNATRuleCommand(verb string, table int) Command {
	if table == 0 {
		return cmd("ip", "-4", "rule", verb, "priority", "820", "fwmark", "0x4e470000/0xffffffff", "lookup", "main", "suppress_prefixlength", "0", "protocol", "249")
	}
	return cmd("ip", "-4", "rule", verb, "priority", "830", "fwmark", fmt.Sprintf("0x%08x/0xffffffff", 0x4e460000|table), "lookup", strconv.Itoa(table), "protocol", "249")
}
func matchesDestinationNATRule(row map[string]any, table int) bool {
	priority, mark, wantTable := uint64(830), uint64(0x4e460000|table), strconv.Itoa(table)
	if table == 0 {
		priority = 820
		mark = 0x4e470000
		wantTable = "main"
	}
	if jsonNumber(row["priority"]) != priority || jsonNumber(row["fwmark"]) != mark || jsonNumber(row["protocol"]) != 249 {
		return false
	}
	actualTable := fmt.Sprint(row["table"])
	if table == 254 {
		wantTable = "main"
	}
	if actualTable != wantTable && !(wantTable == "main" && actualTable == "254") {
		return false
	}
	if mask, ok := row["fwmask"]; ok && jsonNumber(mask) != 0xffffffff {
		return false
	}
	if table == 0 {
		if v, ok := row["suppress_prefixlen"]; !ok || jsonNumber(v) != 0 {
			return false
		}
	}
	for k, v := range row {
		switch k {
		case "priority", "fwmark", "fwmask", "table", "protocol":
		case "src":
			if v != "all" && v != "0.0.0.0/0" {
				return false
			}
		case "suppress_prefixlen":
			if table != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Inline Source NAT next hops use exact protocol-242 selectors in tables
// 30000Ã¢â‚¬â€œ30127. DNAT uses protocol 249 and main/VRF tables below 20000.
// Recognize only selectors owned by the committed configuration; sharing a
// priority or mark prefix alone never establishes ownership.
func ownsSourceNATNextHopSelector(c Config, row map[string]any) bool {
	for _, t := range allPolicyTables(c) {
		if t.NextHop && !t.Disabled && matchesPolicyTableRule(row, t) {
			return true
		}
	}
	return false
}
func (e *Engine) destinationNATSteps(c Config) ([]Step, error) {
	owner := e.Current
	if e.restorePolicyOwner != nil {
		owner = *e.restorePolicyOwner
	}
	old, want := destinationNATTargets(owner), destinationNATTargets(c)
	if len(old) > 0 {
		old[0] = true
	}
	if len(want) > 0 {
		want[0] = true
	}
	if len(old) == 0 && len(want) == 0 && len(c.DestinationNATRules) == 0 && len(owner.DestinationNATRules) == 0 {
		return nil, nil
	}
	raw, err := e.Run(cmd("ip", "-j", "-4", "rule", "show"))
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if err = json.Unmarshal([]byte(raw), &rows); err != nil {
		return nil, err
	}
	actual := map[int]bool{}
	for _, row := range rows {
		if ownsSourceNATNextHopSelector(owner, row) || e.ownsNativeRoutingRule(row) {
			continue
		}
		mark := jsonNumber(row["fwmark"])
		if jsonNumber(row["priority"]) != 820 && jsonNumber(row["priority"]) != 830 && mark&0xfffe0000 != 0x4e460000 {
			continue
		}
		id := int(mark & 0xffff)
		if mark == 0x4e470000 {
			id = 0
		}
		if !old[id] || !matchesDestinationNATRule(row, id) || actual[id] {
			return nil, errors.New("Destination NAT routing selector conflicts with an unowned rule")
		}
		actual[id] = true
	}
	ids := map[int]bool{}
	for id := range old {
		ids[id] = true
	}
	for id := range want {
		ids[id] = true
	}
	ordered := []int{}
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Ints(ordered)
	steps := []Step{}
	for _, id := range ordered {
		if want[id] && !actual[id] {
			steps = append(steps, Step{"Add Destination NAT routing selector", destinationNATRuleCommand("add", id), destinationNATRuleCommand("del", id)})
		}
	}
	previous, readErr := e.Run(cmd("nft", "list", "table", "ip", destinationNATTable))
	exists := readErr == nil
	if exists && !strings.Contains(previous, destinationNATOwner) {
		return nil, errors.New("Destination NAT nftables table is not owned by this dashboard")
	}
	if readErr != nil && !strings.Contains(readErr.Error(), "No such file or directory") {
		return nil, readErr
	}
	if !exists {
		previous = ""
	}
	next := destinationNATNFT(c)
	if exists || next != "" {
		if previous != next {
			batch := next
			if exists {
				batch = "delete table ip " + destinationNATTable + "\n" + batch
			}
			undo := previous
			if next != "" {
				undo = "delete table ip " + destinationNATTable + "\n" + undo
			}
			if _, err = e.Run(Command{Args: []string{"nft", "--check", "-f", "-"}, Input: batch}); err != nil {
				return nil, err
			}
			if destinationNATNFT(e.Current) != next || (!exists && next != "") {
				steps = append(steps, Step{"Update Destination NAT mappings", Command{Args: []string{"nft", "-f", "-"}, Input: batch}, Command{Args: []string{"nft", "-f", "-"}, Input: undo}})
			}
		}
	}
	for _, id := range ordered {
		if actual[id] && !want[id] {
			steps = append(steps, Step{"Remove Destination NAT routing selector", destinationNATRuleCommand("del", id), destinationNATRuleCommand("add", id)})
		}
	}
	return steps, nil
}
func (s *Server) destinationNATAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/destination-nat/status" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	e := s.Engine
	e.mu.Lock()
	defer e.mu.Unlock()
	counts := map[string]sourceNATCounter{}
	current := e.Current
	if e.Pending != nil {
		current = e.Pending.Proposed
	}
	if s.Demo || len(destinationNATTargets(current)) == 0 {
		reply(w, map[string]any{"available": !s.Demo, "counters": counts})
		return true
	}
	raw, err := e.Run(cmd("nft", "-j", "list", "table", "ip", destinationNATTable))
	if err != nil {
		reply(w, map[string]any{"available": false, "counters": counts})
		return true
	}
	var doc sourceNATCounterDocument
	if err = json.Unmarshal([]byte(raw), &doc); err != nil {
		fail(w, 503, err)
		return true
	}
	for _, row := range doc.NFT {
		if row.Rule != nil && row.Rule.Comment != "" {
			for _, x := range row.Rule.Expr {
				if x.Counter != nil {
					v := counts[row.Rule.Comment]
					v.Packets += x.Counter.Packets
					v.Bytes += x.Counter.Bytes
					counts[row.Rule.Comment] = v
				}
			}
		}
	}
	reply(w, map[string]any{"available": true, "counters": counts})
	return true
}

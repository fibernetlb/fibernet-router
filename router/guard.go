package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Guards restrict forwarding only. Their protection is independent of whether
// the allowed egress exists, is administratively up, or currently has a route.
type ForwardingGuard struct {
	ItemNotes

	Name        string `json:"name"`
	Ingress     string `json:"ingress"`
	Destination string `json:"destination"`
	Egress      string `json:"egress"`
	Disabled    bool   `json:"disabled,omitempty"`
}

const guardTableName = "natdeck_guard"
const guardOwner = "Managed by Natdeck forwarding guards"

func validateGuards(c Config) error {
	if err := validateFirewall(c); err != nil {
		return err
	}
	if len(c.ForwardingGuards) > 64 {
		return errors.New("forwarding guards support up to 64 entries")
	}
	names := map[string]bool{}
	for i, g := range c.ForwardingGuards {
		if strings.TrimSpace(g.Name) == "" || !validVLANLabel(g.Name) || names[g.Name] {
			return errors.New("forwarding guards require unique single-line names of up to 64 characters")
		}
		names[g.Name] = true
		if !validIface(g.Ingress) || !validIface(g.Egress) {
			return errors.New("forwarding guard requires valid incoming and allowed outgoing interfaces")
		}
		p, err := netip.ParsePrefix(g.Destination)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 || !ipv4(p.Addr().String()) || p.Overlaps(netip.MustParsePrefix("127.0.0.0/8")) || p.Overlaps(netip.MustParsePrefix("224.0.0.0/3")) {
			return errors.New("forwarding guard destination must be an explicit canonical unicast IPv4 prefix")
		}
		for _, ip := range protectedIPs {
			if p.Contains(netip.MustParseAddr(ip)) {
				return errors.New("forwarding guard destination covers protected management/upstream addresses")
			}
		}
		if g.Disabled {
			continue
		}
		if c.NAT.FlowOffload {
			return errors.New("disable and commit flow offload before enabling forwarding guards")
		}
		for _, other := range c.ForwardingGuards[:i] {
			if !other.Disabled && g.Ingress == other.Ingress && g.Egress != other.Egress {
				q, err := netip.ParsePrefix(other.Destination)
				if err == nil && p.Overlaps(q) {
					return errors.New("overlapping enabled guards on one incoming interface must use the same allowed outgoing interface")
				}
			}
		}
	}
	return nil
}

func guardNFT(c Config) string {
	var rules strings.Builder
	rules.WriteString(firewallNFT(c))
	for _, g := range c.ForwardingGuards {
		if !g.Disabled {
			fmt.Fprintf(&rules, "  iifname %q ip daddr %s oifname != %q counter drop\n", g.Ingress, g.Destination, g.Egress)
		}
	}
	if rules.Len() == 0 && c.QUICLearning == nil {
		return ""
	}
	return "table inet " + guardTableName + " {\n comment \"" + guardOwner + "\"\n" + firewallDNSSets(c) + quicSets(c) + quicObserver(c) + " chain forward { type filter hook forward priority -10; policy accept;\n" + rules.String() + " }\n}\n"
}

// The union may deliberately contain different egress restrictions for the same
// traffic during an edit. Both restrictions apply until the transaction finishes.
func guardUnion(configs ...Config) Config {
	union := Config{}
	seen := map[string]bool{}
	for _, c := range configs {
		if c.QUICLearning != nil {
			union.QUICLearning = c.QUICLearning
		}
		for _, r := range c.FirewallRules {
			key := firewallIdentity(r)
			if !r.Disabled && !seen[key] {
				union.FirewallRules = append(union.FirewallRules, r)
				seen[key] = true
			}
		}
		for _, g := range c.ForwardingGuards {
			key := g.Ingress + "/" + g.Destination + "/" + g.Egress
			if !g.Disabled && !seen[key] {
				union.ForwardingGuards = append(union.ForwardingGuards, g)
				seen[key] = true
			}
		}
	}
	return union
}

// add is idempotent; delete and replacement share one nft transaction. This
// also makes journal undo safe when an early-boot restore repaired the table.
func guardCommand(rules string) Command {
	return Command{Args: []string{"nft", "-f", "-"}, Input: "add table inet " + guardTableName + "\ndelete table inet " + guardTableName + "\n" + rules}
}

func (e *Engine) guardTableExists() (bool, error) {
	out, err := e.Run(cmd("nft", "-j", "-t", "list", "table", "inet", guardTableName))
	if err != nil {
		// Distinguish a missing table from permission/netlink/utility failures.
		all, listErr := e.Run(cmd("nft", "-j", "list", "tables"))
		if listErr != nil {
			return false, listErr
		}
		var doc struct {
			NFT []struct {
				Table *struct{ Family, Name string } `json:"table"`
			} `json:"nftables"`
		}
		if json.Unmarshal([]byte(all), &doc) != nil || doc.NFT == nil {
			return false, errors.New("cannot inspect nftables tables for forwarding guard ownership")
		}
		for _, item := range doc.NFT {
			if item.Table != nil && item.Table.Family == "inet" && item.Table.Name == guardTableName {
				return false, err
			}
		}
		return false, nil
	}
	var doc struct {
		NFT []struct {
			Table *struct{ Family, Name, Comment string } `json:"table"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return false, errors.New("cannot inspect forwarding guard table")
	}
	for _, item := range doc.NFT {
		if item.Table != nil && item.Table.Family == "inet" && item.Table.Name == guardTableName && item.Table.Comment == guardOwner {
			return true, nil
		}
	}
	return false, errors.New("nftables table natdeck_guard is not owned by this application; refusing to replace it")
}

func (e *Engine) noGuardFlowtables() error {
	out, err := e.Run(cmd("nft", "-j", "-t", "list", "ruleset"))
	if err != nil {
		return err
	}
	var doc struct {
		NFT []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil || doc.NFT == nil {
		return errors.New("cannot inspect nftables flowtables before protecting forwarding")
	}
	for _, item := range doc.NFT {
		if _, ok := item["flowtable"]; ok {
			return errors.New("an nftables flowtable can bypass forwarding guards; remove offload and commit that change first")
		}
	}
	return nil
}

func (e *Engine) checkGuardCommand(c Command) error {
	_, err := e.Run(Command{Args: []string{"nft", "--check", "-f", "-"}, Input: c.Input})
	return err
}

func (e *Engine) guardSteps(c Config) (before, after []Step, err error) {
	if len(c.ForwardingGuards)+len(c.FirewallRules) == 0 && c.QUICLearning == nil && len(e.Current.ForwardingGuards)+len(e.Current.FirewallRules) == 0 && e.Current.QUICLearning == nil {
		return
	}
	old, next := guardNFT(e.Current), guardNFT(c)
	union := guardNFT(guardUnion(e.Current, c))
	if old != "" && c.NAT.FlowOffload {
		return nil, nil, errors.New("disable or remove guards and commit that change separately before enabling flow offload")
	}
	if next != "" && e.Current.NAT.FlowOffload {
		return nil, nil, errors.New("disable and commit flow offload in a separate apply before enabling forwarding guards")
	}
	exists, err := e.guardTableExists()
	if err != nil {
		return nil, nil, err
	}
	if union != "" {
		if err = e.noGuardFlowtables(); err != nil {
			return nil, nil, err
		}
	}
	if union != "" {
		protect, undo := guardCommand(union), guardCommand(old)
		if err = e.checkGuardCommand(protect); err != nil {
			return nil, nil, err
		}
		before = append(before, Step{"Protect forwarding before network changes", protect, undo})
	}
	if union != next || (union == "" && exists) {
		finish, undo := guardCommand(next), guardCommand(union)
		if err = e.checkGuardCommand(finish); err != nil {
			return nil, nil, err
		}
		after = append(after, Step{"Finish forwarding guard changes", finish, undo})
	}
	return
}

// Restore protection before any boot reconciliation or pending journal undo.
// Repeated calls are safe and never enable IP forwarding or touch other tables.
func (e *Engine) restoreGuards(configs ...Config) error {
	count := 0
	for _, c := range configs {
		if err := validateGuards(c); err != nil {
			return err
		}
		count += len(c.ForwardingGuards) + len(c.FirewallRules)
		if c.QUICLearning != nil {
			count++
		}
	}
	if count == 0 {
		return nil
	}
	rules := guardNFT(guardUnion(configs...))
	exists, err := e.guardTableExists()
	if err != nil {
		return err
	}
	if rules == "" && !exists {
		return nil
	}
	if rules != "" {
		if err = e.noGuardFlowtables(); err != nil {
			return err
		}
	}
	operation := guardCommand(rules)
	if err = e.checkGuardCommand(operation); err != nil {
		return err
	}
	_, err = e.Run(operation)
	return err
}

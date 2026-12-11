package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"unicode/utf8"
)

var firewallAddressFields = []string{"sources", "destinations", "sourceExcludedSubnets", "destinationExcludedSubnets"}

func canonicalFirewallHostname(value string) (string, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if len(name) == 0 || len(name) > 253 {
		return "", errors.New("hostname must contain 1–253 characters")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", errors.New("enter IP addresses as subnets, not hostnames")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid DNS hostname")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("use a DNS hostname without URL, wildcard, port or path")
			}
		}
	}
	return name, nil
}
func firewallStaticField(r FirewallRule, field string) []string {
	switch field {
	case "sources":
		return r.Sources
	case "destinations":
		return r.Destinations
	case "sourceExcludedSubnets":
		return r.SourceExcludedSubnets
	case "destinationExcludedSubnets":
		return r.DestinationExcludedSubnets
	}
	return nil
}
func validFirewallDNSPrefix(text string) bool {
	p, err := netip.ParsePrefix(text)
	return err == nil && p.Addr().Is4() && p.Bits() == 32 && p == p.Masked() && !p.Addr().IsUnspecified() && !p.Addr().IsMulticast() && p.Addr().String() != "255.255.255.255"
}
func firewallDomainNames(rules []FirewallRule, enabledOnly bool) []string {
	names := map[string]bool{}
	for _, r := range rules {
		if enabledOnly && r.Disabled {
			continue
		}
		for _, values := range r.Domains {
			for _, name := range values {
				names[name] = true
			}
		}
	}
	result := []string{}
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}
func firewallDNSReady(r FirewallRule) bool {
	for _, names := range r.Domains {
		for _, name := range names {
			values := r.DNSAddresses[name]
			if len(values) == 0 {
				return false
			}
			for _, v := range values {
				if !validFirewallDNSPrefix(v) {
					return false
				}
			}
		}
	}
	return true
}
func firewallCombinedField(r FirewallRule, field string) []string {
	values := append([]string{}, firewallStaticField(r, field)...)
	for _, name := range r.Domains[field] {
		values = append(values, r.DNSAddresses[name]...)
	}
	return mergeAddressSubnets(values, nil)
}
func validateFirewallDNS(r FirewallRule) error {
	validFields := map[string]bool{}
	for _, f := range firewallAddressFields {
		validFields[f] = true
	}
	referenced := map[string]bool{}
	for field, names := range r.Domains {
		if !validFields[field] || len(names) > 16 {
			return errors.New("use at most 16 hostnames in each firewall address field")
		}
		seen := map[string]bool{}
		for _, name := range names {
			normalized, err := canonicalFirewallHostname(name)
			if err != nil || normalized != name || seen[name] {
				return errors.New("firewall hostnames must be unique canonical DNS names")
			}
			seen[name] = true
			referenced[name] = true
		}
	}
	if len(r.DNSAddresses) > 64 {
		return errors.New("too many firewall DNS snapshots")
	}
	for name, rows := range r.DNSAddresses {
		if !referenced[name] || len(rows) > 64 {
			return errors.New("DNS snapshots must belong to this rule, with at most 64 IPv4 addresses per hostname")
		}
		seen := map[string]bool{}
		for _, text := range rows {
			if !validFirewallDNSPrefix(text) || seen[text] {
				return errors.New("DNS snapshots require unique unicast IPv4 /32 addresses")
			}
			seen[text] = true
		}
	}
	if !r.Disabled && !firewallDNSReady(r) {
		return errors.New("resolve every firewall hostname successfully before enabling or applying the rule")
	}
	for field, comments := range r.DomainComments {
		if !validFields[field] || len(comments) > 16 {
			return errors.New("invalid firewall hostname comment field")
		}
		for name, text := range comments {
			found := false
			for _, n := range r.Domains[field] {
				if n == name {
					found = true
				}
			}
			if !found || !utf8.ValidString(text) || utf8.RuneCountInString(text) > 512 {
				return errors.New("hostname comments require a selected hostname and at most 512 characters")
			}
		}
	}
	for _, field := range firewallAddressFields {
		if len(firewallCombinedField(r, field)) > 256 {
			return errors.New("static and DNS addresses together exceed 256 entries in a firewall field")
		}
	}
	return nil
}
func firewallDNSSetName(r FirewallRule, field string) string {
	copy := r
	copy.DNSAddresses = nil
	copy.DomainComments = nil
	copy.ItemNotes = ItemNotes{}
	copy.Disabled = false
	raw, _ := json.Marshal(copy)
	sum := sha256.Sum256(raw)
	index := 0
	for i, v := range firewallAddressFields {
		if field == v {
			index = i
		}
	}
	return fmt.Sprintf("fw_dns_%x_%d", sum[:8], index)
}
func firewallDNSSets(c Config) string {
	var b strings.Builder
	for _, r := range c.FirewallRules {
		if r.Disabled || !firewallDNSReady(r) {
			continue
		}
		for _, field := range firewallAddressFields {
			if len(r.Domains[field]) > 0 {
				fmt.Fprintf(&b, " set %s { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n", firewallDNSSetName(r, field), strings.Join(firewallCombinedField(r, field), ", "))
			}
		}
	}
	return b.String()
}
func firewallDNSSetUpdate(before, after Config) string {
	var b strings.Builder
	for i, r := range after.FirewallRules {
		if r.Disabled || !firewallDNSReady(r) {
			continue
		}
		for _, field := range firewallAddressFields {
			if len(r.Domains[field]) > 0 && !same(firewallCombinedField(before.FirewallRules[i], field), firewallCombinedField(r, field)) {
				name := firewallDNSSetName(r, field)
				fmt.Fprintf(&b, "flush set inet %s %s\nadd element inet %s %s { %s }\n", guardTableName, name, guardTableName, name, strings.Join(firewallCombinedField(r, field), ", "))
			}
		}
	}
	return b.String()
}

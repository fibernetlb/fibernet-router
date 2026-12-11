package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Packet filters apply only to transit traffic, leaving host input/output alone.
type FirewallRule struct {
	Domains        map[string][]string          `json:"domains,omitempty"`
	DNSAddresses   map[string][]string          `json:"dnsAddresses,omitempty"`
	DomainComments map[string]map[string]string `json:"domainComments,omitempty"`
	ItemNotes

	Name                       string   `json:"name"`
	Protocol                   string   `json:"protocol"`
	DestinationPort            int      `json:"destinationPort"`
	Ingress                    string   `json:"ingress,omitempty"`
	Egress                     string   `json:"egress,omitempty"`
	Disabled                   bool     `json:"disabled,omitempty"`
	TCPObservedOnly            bool     `json:"tcpObservedOnly,omitempty"`
	Sources                    []string `json:"sources,omitempty"`
	Destinations               []string `json:"destinations,omitempty"`
	SourceExcludedSubnets      []string `json:"sourceExcludedSubnets,omitempty"`
	DestinationExcludedSubnets []string `json:"destinationExcludedSubnets,omitempty"`
}

func validateFirewall(c Config) error {
	if err := validateQUICLearning(c); err != nil {
		return err
	}
	if len(c.FirewallRules) > 64 {
		return errors.New("at most 64 firewall rules")
	}
	names := map[string]bool{}
	totalPrefixes := 0
	for _, r := range c.FirewallRules {
		if err := validateFirewallDNS(r); err != nil {
			return fmt.Errorf("firewall %q: %w", r.Name, err)
		}
		if r.Name == "" || r.Name != strings.TrimSpace(r.Name) || !validVLANLabel(r.Name) || names[r.Name] {
			return errors.New("firewall rules require unique single-line names up to 64 characters")
		}
		names[r.Name] = true
		if r.Protocol != "udp" && r.Protocol != "tcp" && r.Protocol != "any" {
			return errors.New("firewall protocol must be Any, TCP or UDP")
		}
		if r.DestinationPort < 0 || r.DestinationPort > 65535 {
			return errors.New("firewall destination port must be 1-65535, or 0 for any port")
		}
		if r.Protocol == "any" && r.DestinationPort != 0 {
			return errors.New("choose TCP or UDP to match a destination port")
		}
		for fieldIndex, field := range []struct {
			name string
			rows []string
		}{{"source subnets", r.Sources}, {"destination subnets", r.Destinations}, {"excluded source subnets", r.SourceExcludedSubnets}, {"excluded destination subnets", r.DestinationExcludedSubnets}} {
			if len(field.rows) > 256 {
				return fmt.Errorf("firewall rule %q supports at most 256 %s", r.Name, field.name)
			}
			totalPrefixes += len(firewallCombinedField(r, firewallAddressFields[fieldIndex]))
			for _, value := range field.rows {
				p, err := netip.ParsePrefix(value)
				if err != nil || !p.Addr().Is4() || p != p.Masked() {
					return fmt.Errorf("firewall rule %q: %s require canonical IPv4 subnets such as 192.0.2.0/24", r.Name, field.name)
				}
			}
		}
		if totalPrefixes > 8192 {
			return errors.New("firewall supports at most 8,192 subnet entries across all rules")
		}
		if r.Ingress != "" && !validIface(r.Ingress) || r.Egress != "" && !validIface(r.Egress) {
			return errors.New("invalid firewall interface")
		}
		if !r.Disabled && c.NAT.FlowOffload {
			return errors.New("disable and commit software flow offload before enabling firewall rules")
		}
		if r.TCPObservedOnly && (r.Protocol != "udp" || r.DestinationPort != 443 || c.QUICLearning == nil) {
			return errors.New("TCP-observed rules require UDP destination port 443 and automatic-list settings")
		}
	}
	if len(firewallDomainNames(c.FirewallRules, false)) > 128 {
		return errors.New("firewall supports at most 128 unique hostnames")
	}
	return nil
}

func firewallNFT(c Config) string {
	var b strings.Builder
	for _, r := range c.FirewallRules {
		if r.Disabled || !firewallDNSReady(r) {
			continue
		}
		b.WriteString("  ")
		if r.Ingress != "" {
			fmt.Fprintf(&b, "iifname %q ", r.Ingress)
		}
		if r.Egress != "" {
			fmt.Fprintf(&b, "oifname %q ", r.Egress)
		}
		for i, field := range []struct {
			selector string
			rows     []string
		}{{"ip saddr", r.Sources}, {"ip daddr", r.Destinations}, {"ip saddr !=", r.SourceExcludedSubnets}, {"ip daddr !=", r.DestinationExcludedSubnets}} {
			if len(r.Domains[firewallAddressFields[i]]) > 0 {
				fmt.Fprintf(&b, "%s @%s ", field.selector, firewallDNSSetName(r, firewallAddressFields[i]))
			} else if len(field.rows) > 0 {
				fmt.Fprintf(&b, "%s { %s } ", field.selector, strings.Join(mergeAddressSubnets(field.rows, nil), ", "))
			}
		}
		if r.DestinationPort > 0 {
			fmt.Fprintf(&b, "%s dport %d ", r.Protocol, r.DestinationPort)
		} else if r.Protocol != "any" {
			fmt.Fprintf(&b, "meta l4proto %s ", r.Protocol)
		}
		if r.TCPObservedOnly {
			b.WriteString("ip saddr . ip daddr @quic_learned ip daddr != @quic_excluded ")
		}
		fmt.Fprintf(&b, "counter drop comment %q\n", "Firewall: "+r.Name)
	}
	return b.String()
}

func firewallIdentity(r FirewallRule) string {
	r.ItemNotes = ItemNotes{}
	r.DNSAddresses = nil
	r.DomainComments = nil
	r.Disabled = false
	value, _ := json.Marshal(r)
	return "firewall/" + string(value)
}

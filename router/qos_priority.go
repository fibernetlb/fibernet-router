package main

import (
	"fmt"
	"strings"
)

// Match fields describe the client's outbound request. The classifier sees
// the reply after reverse NAT, so addresses and transport ports are reversed.
type QoSPriorityRule struct {
	ASNMatch
	TransportMatch
	Name                     string `json:"name"`
	Priority                 int    `json:"priority,omitempty"`
	Disabled                 bool   `json:"disabled,omitempty"`
	SourceExcludedPorts      string `json:"sourceExcludedPorts,omitempty"`
	DestinationExcludedPorts string `json:"destinationExcludedPorts,omitempty"`
}

func validateQoSPriorityRules(rows []QoSPriorityRule) error {
	if len(rows) > 64 {
		return fmt.Errorf("at most 64 QoS priority rules")
	}
	for _, r := range rows {
		if strings.TrimSpace(r.Name) == "" || len(r.Name) > 64 || len(r.Comment) > 512 {
			return fmt.Errorf("priority rules need a name of 1–64 characters and a comment up to 512 characters")
		}
		if err := validateTransportMatch(r.TransportMatch); err != nil {
			return err
		}
		if err := validateTransportMatch(TransportMatch{Protocol: r.Protocol, SourcePorts: r.SourceExcludedPorts, DestinationPorts: r.DestinationExcludedPorts}); err != nil {
			return fmt.Errorf("excluded ports: %w", err)
		}
		if err := validateASNMatch(r.ASNMatch); err != nil {
			return err
		}
		for _, side := range []struct {
			ids      []uint32
			prefixes []string
		}{{r.SourceASNs, r.SourceASNPrefixes}, {r.DestinationASNs, r.DestinationASNPrefixes}} {
			if len(side.ids) > 0 && len(side.prefixes) == 0 {
				return fmt.Errorf("resolve nonempty ASN prefixes before saving QoS")
			}
		}
		for _, refs := range [][]string{r.SourceAddressLists, r.DestinationAddressLists, r.SourceExcludedAddressLists, r.DestinationExcludedAddressLists} {
			seen := map[string]bool{}
			if len(refs) > 16 {
				return fmt.Errorf("at most 16 address lists per field")
			}
			for _, name := range refs {
				if !validVLANLabel(name) || strings.TrimSpace(name) == "" || seen[name] {
					return fmt.Errorf("invalid or duplicate QoS address-list reference")
				}
				seen[name] = true
			}
		}
		protocol, _ := transportProtocol(r.Protocol)
		if protocol == "" && len(r.SourceStaticSubnets)+len(r.DestinationStaticSubnets)+len(r.SourceASNs)+len(r.DestinationASNs)+len(r.SourceAddressLists)+len(r.DestinationAddressLists)+len(r.SourceExcludedSubnets)+len(r.DestinationExcludedSubnets)+len(r.SourceExcludedAddressLists)+len(r.DestinationExcludedAddressLists) == 0 {
			return fmt.Errorf("priority rule %q needs at least one match; use 0.0.0.0/0 for an explicit all-traffic match", r.Name)
		}
	}
	return nil
}

func resolveQoSPriority(p QoSProfile, c Config) (QoSProfile, error) {
	p.PriorityRules = append([]QoSPriorityRule(nil), p.PriorityRules...)
	for i := range p.PriorityRules {
		r := &p.PriorityRules[i]
		if r.Disabled {
			continue
		}
		for _, refs := range [][]string{r.SourceAddressLists, r.DestinationAddressLists, r.SourceExcludedAddressLists, r.DestinationExcludedAddressLists} {
			for _, name := range refs {
				found := false
				for _, list := range c.AddressLists {
					if list.Name == name {
						found = true
					}
				}
				if !found {
					return p, fmt.Errorf("QoS rule %q references missing address list %q; edit the rule before applying", r.Name, name)
				}
			}
		}
		src := mergeAddressSubnets(mergeAddressSubnets(r.SourceStaticSubnets, r.SourceASNPrefixes), addressListSubnets(c, r.SourceAddressLists))
		dst := mergeAddressSubnets(mergeAddressSubnets(r.DestinationStaticSubnets, r.DestinationASNPrefixes), addressListSubnets(c, r.DestinationAddressLists))
		// A disabled/empty positive list must never widen a rule into Any.
		if (len(r.SourceAddressLists) > 0 && len(src) == 0) || (len(r.DestinationAddressLists) > 0 && len(dst) == 0) {
			r.Disabled = true
			continue
		}
		r.SourceStaticSubnets = src
		r.SourceASNPrefixes = nil
		r.DestinationStaticSubnets = dst
		r.DestinationASNPrefixes = nil
		r.ASNMatch = resolvedMatchExclusions(c, r.ASNMatch)
	}
	return p, nil
}

func qosPriorityNFT(p QoSProfile) string {
	var b strings.Builder
	if len(p.PrioritySubnets) > 0 {
		b.WriteString(" ip daddr @priority_clients counter meta priority set 0x71000011 return;\n")
	}
	for i, r := range p.PriorityRules {
		if r.Disabled {
			continue
		}
		match := ""
		for _, side := range []struct {
			field    string
			rows     []string
			negative bool
		}{{"daddr", mergeAddressSubnets(r.SourceStaticSubnets, r.SourceASNPrefixes), false}, {"saddr", mergeAddressSubnets(r.DestinationStaticSubnets, r.DestinationASNPrefixes), false}, {"daddr", r.SourceExcludedSubnets, true}, {"saddr", r.DestinationExcludedSubnets, true}} {
			if len(side.rows) > 0 {
				op := ""
				if side.negative {
					op = "!= "
				}
				match += " ip " + side.field + " " + op + "{ " + strings.Join(side.rows, ", ") + " }"
			}
		}
		fmt.Fprintf(&b, "%s%s counter meta priority set 0x71000011 return comment %q;\n", match, transportNFT(r.TransportMatch, true)+qosExcludedPortsNFT(r), fmt.Sprintf("QoS priority rule %d: %s", i+1, r.Name))
	}
	b.WriteString(" counter meta priority set 0x71000012;\n")
	return b.String()
}

// QoS classifies download replies after reverse NAT. Request source ports
// therefore match reply destination ports, and request destinations match sport.
func qosExcludedPortsNFT(r QoSPriorityRule) string {
	protocol, _ := transportProtocol(r.Protocol)
	if !transportHasPorts(protocol) {
		return ""
	}
	header := protocol
	if strings.Contains(protocol, ",") {
		header = "th"
	}
	out := ""
	for _, entry := range []struct{ field, text string }{{"dport", r.SourceExcludedPorts}, {"sport", r.DestinationExcludedPorts}} {
		ranges, _ := transportPorts(entry.text)
		if len(ranges) > 0 {
			out += " " + header + " " + entry.field + " != { " + transportPortsText(ranges) + " }"
		}
	}
	return out
}

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// A distinct alias records current-rule reconstruction, not historical proof
// of which rule originally created a connection before tracking existed.
func sourceRecoveryCode(id string) uint32 {
	sum := sha256.Sum256([]byte("source-recovery:" + id))
	code := binary.BigEndian.Uint32(sum[:4])
	if code == 0 {
		return 1
	}
	return code
}
func sourceCodeLiteral(code uint32) string {
	parts := []string{}
	for bit := 0; bit < 32; bit++ {
		if code&(uint32(1)<<bit) != 0 {
			parts = append(parts, strconv.Itoa(bit))
		}
	}
	return "(" + strings.Join(parts, " | ") + ")"
}
func sourceRecoveryNFT(c Config) string {
	var b strings.Builder
	eligible := []string{dnatZeroLabel()}
	fmt.Fprintf(&b, " set recovery_eligible { type ct_label; elements = { %s }; }\n", strings.Join(eligible, ", "))
	b.WriteString(" set recovery_unknown { typeof ct id; flags dynamic,timeout; timeout 60s; size 65536; }\n counter recovery_connections {}\n counter recovery_unsupported {}\n")
	return b.String() + sourceRecoveryClassifiers(c)
}
func sourceRecoveryClassifiers(c Config) string {
	// c is passed saved, and resolution stays confined to matcher generation.
	identities := map[string]SourceNATRule{}
	for _, r := range c.SourceNATRules {
		identities[r.Name] = r
	}
	resolved := resolveAddressListMatches(c)
	inactive := inactiveReturnPolicies(resolved)
	var declarations, rules strings.Builder
	index := 0
	for _, r := range orderedSourceNATRules(resolved) {
		if r.Disabled || !sourceIngressAvailable(resolved, r) || inactive[r.Name] != "" {
			continue
		}
		outputs := []string{}
		for _, iface := range r.Egress {
			if interfaceAvailable(resolved, iface) {
				outputs = append(outputs, strconv.Quote(iface))
			}
		}
		sources := sourceNATSources(r)
		if len(outputs) == 0 || len(sources) == 0 || (len(r.DestinationAddressLists) > 0 && len(r.Destinations) == 0) {
			continue
		}
		public, err := sourceNATPublicPrefix(r.PublicIP)
		if err != nil {
			continue
		}
		r.ASNMatch = protectAnySource(resolvedMatchExclusions(resolved, r.ASNMatch), sources)
		i := index
		index++
		sets := []struct {
			name    string
			rows    []string
			field   string
			exclude bool
		}{{"src", sources, "ct original ip saddr", false}, {"dst", r.Destinations, "ct reply ip saddr", false}, {"src_ex", r.SourceExcludedSubnets, "ct original ip saddr", true}, {"dst_ex", r.DestinationExcludedSubnets, "ct reply ip saddr", true}}
		match := ""
		for _, set := range sets {
			if len(set.rows) == 0 {
				continue
			}
			name := fmt.Sprintf("recovery_%s_%d", set.name, i)
			fmt.Fprintf(&declarations, " set %s { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n", name, strings.Join(set.rows, ", "))
			operator := ""
			if set.exclude {
				operator = " !="
			}
			match += " " + set.field + operator + " @" + name
		}
		match += " ct reply ip daddr " + public.String()
		if !r.AnyIngress {
			match += " " + ingressMatchNFT(resolved, r.Ingress, r.Ingresses)
		} else {
			match += " meta iif != 0"
		}
		match += " oifname { " + strings.Join(outputs, ", ") + " }"
		protocol, _ := transportProtocol(r.Protocol)
		if protocol != "" {
			selector := protocol
			if strings.Contains(selector, ",") {
				selector = "{ " + strings.ReplaceAll(selector, ",", ", ") + " }"
			}
			match += " ct original protocol " + selector
		}
		srcPorts, _ := transportPorts(r.SourcePorts)
		dstPorts, _ := transportPorts(r.DestinationPorts)
		if len(srcPorts) > 0 {
			match += " ct original proto-src { " + transportPortsText(srcPorts) + " }"
		}
		if len(dstPorts) > 0 {
			match += " ct reply proto-src { " + transportPortsText(dstPorts) + " }"
		}
		id := sourceNATSeriesID(identities[r.Name])
		code := sourceCodeLiteral(sourceRecoveryCode(id))
		fmt.Fprintf(&declarations, " chain tag_%s {\n ct label set (ct label & %s) | %s\n ct label & %s == %s counter name recovery_connections return\n add @recovery_unknown { ct id timeout 60s } counter name recovery_unsupported\n return\n }\n", id, dnatLabelBits(32, 127), code, dnatLabelBits(0, 31), code)
		fmt.Fprintf(&rules, " %s goto tag_%s comment %s\n", strings.TrimSpace(match), id, strconv.Quote("Recover current Source NAT match "+r.Name))
	}
	declarations.WriteString(" chain recover_old {\n")
	declarations.WriteString(rules.String())
	declarations.WriteString(" add @recovery_unknown { ct id timeout 60s }\n return\n }\n")
	declarations.WriteString(" chain recover_entry {\n ct id @recovery_unknown return\n limit rate 5000/second burst 1000 packets jump recover_old\n }\n")
	fmt.Fprintf(&declarations, " chain recover { type filter hook postrouting priority 109; policy accept;\n ct status snat ct direction original ct label & %s @recovery_eligible jump recover_entry\n }\n", dnatLabelBits(0, 31))
	return declarations.String()
}

// Hash only the configuration dependencies, not the potentially large rendered
// ASN interval sets on every five-second collection tick.
func sourceTrafficRevision(c Config) string {
	raw, _ := json.Marshal(struct {
		Rules      []SourceNATRule
		Lists      []AddressList
		Interfaces []InterfaceState
		VLANs      []VLAN
		Inactive   map[string]string
		Order      bool
	}{c.SourceNATRules, c.AddressLists, c.Interfaces, c.VLANs, inactiveReturnPolicies(c), c.SourceNATOrderByPosition})
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("ready:recovery:%x", sum[:])
}

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// The optional mode keeps existing diagnostic API clients compatible.

type torchPortRange struct{ first, last uint16 }

var torchCollectNames = []string{"source", "destination", "source6", "destination6", "macProtocol", "protocol", "ports", "vlan", "dscp"}

func torchProtocol(text string) (int, error) {
	values := map[string]int{"": -1, "all": -1, "any": -1, "icmp": 1, "icmpv6": 58, "igmp": 2, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "ah": 51, "ospf": 89, "sctp": 132}
	if n, ok := values[strings.ToLower(text)]; ok {
		return n, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 0 || n > 255 {
		return 0, errors.New("IP protocol must be any, a supported name, or 0–255")
	}
	return n, nil
}
func torchPortRanges(text string) ([]torchPortRange, error) {
	if text == "" || text == "any" {
		return nil, nil
	}
	fields := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r' })
	if len(fields) == 0 || len(fields) > 32 {
		return nil, errors.New("use up to 32 ports or port ranges")
	}
	result := []torchPortRange{}
	for _, field := range fields {
		parts := strings.FieldsFunc(field, func(r rune) bool { return r == '-' || r == ':' })
		if len(parts) < 1 || len(parts) > 2 || strings.HasPrefix(field, "-") || strings.HasSuffix(field, "-") || strings.HasPrefix(field, ":") || strings.HasSuffix(field, ":") {
			return nil, errors.New("ports must be 1–65535 or ascending ranges such as 1000-2000")
		}
		for _, c := range field {
			if (c < '0' || c > '9') && c != '-' && c != ':' {
				return nil, errors.New("invalid port list")
			}
		}
		if strings.Count(field, "-")+strings.Count(field, ":") > 1 {
			return nil, errors.New("invalid port range")
		}
		first, err := strconv.Atoi(parts[0])
		if err != nil || first < 1 || first > 65535 {
			return nil, errors.New("port outside 1–65535")
		}
		last := first
		if len(parts) == 2 {
			last, err = strconv.Atoi(parts[1])
			if err != nil || last < first || last > 65535 {
				return nil, errors.New("port range must ascend within 1–65535")
			}
		}
		result = append(result, torchPortRange{uint16(first), uint16(last)})
	}
	return result, nil
}
func validateTorchMikroTik(r torchRequest) error {
	if _, err := torchProtocol(r.Protocol); err != nil {
		return err
	}
	if r.Port < 0 || r.Port > 65535 {
		return errors.New("port outside 0–65535")
	}
	for _, field := range []struct {
		text   string
		family int
	}{{r.Address, 0}, {r.SourceAddress, 4}, {r.DestinationAddress, 4}, {r.SourceAddress6, 6}, {r.DestinationAddress6, 6}} {
		if field.text == "" {
			continue
		}
		p, ok := torchAddressPrefix(field.text)
		if !ok || p != p.Masked() || (field.family == 4 && !p.Addr().Is4()) || (field.family == 6 && !p.Addr().Is6()) {
			return errors.New("address filters must be IP addresses or canonical prefixes of the selected family")
		}
	}
	if r.MACProtocol != "" && r.MACProtocol != "all" && r.MACProtocol != "ip" && r.MACProtocol != "ipv6" && r.MACProtocol != "arp" {
		return errors.New("MAC protocol must be all, ip, ipv6 or arp")
	}
	if r.MACAddress != "" {
		mac, err := net.ParseMAC(r.MACAddress)
		if err != nil || len(mac) != 6 {
			return errors.New("MAC address must be a six-byte Ethernet address")
		}
	}
	for _, text := range []string{r.Ports, r.SourcePorts, r.DestinationPorts} {
		if _, err := torchPortRanges(text); err != nil {
			return err
		}
	}
	if r.VLANID != nil && (*r.VLANID < 0 || *r.VLANID > 4095) {
		return errors.New("VLAN ID must be 0–4095 or blank for any")
	}
	if r.DSCP != nil && (*r.DSCP < 0 || *r.DSCP > 63) {
		return errors.New("DSCP must be 0–63 or blank for any")
	}
	if r.Direction != "" && r.Direction != "both" && r.Direction != "rx" && r.Direction != "tx" {
		return errors.New("direction must be both, rx or tx")
	}
	if r.SampleSeconds != 0 && r.SampleSeconds != 1 && r.SampleSeconds != 2 && r.SampleSeconds != 5 {
		return errors.New("sample interval must be 1, 2 or 5 seconds")
	}
	if r.MaxRows != 0 && r.MaxRows != 100 && r.MaxRows != 500 && r.MaxRows != 2048 {
		return errors.New("row limit must be 100, 500 or 2048")
	}
	seen := map[string]bool{}
	for _, name := range r.Collect {
		valid := false
		for _, allowed := range torchCollectNames {
			if name == allowed {
				valid = true
			}
		}
		if !valid || seen[name] {
			return errors.New("invalid or duplicate collection field")
		}
		seen[name] = true
	}
	return nil
}
func resolveTorchMikroTik(c Config, r torchRequest) (torchRequest, error) {
	for _, field := range []struct {
		text        string
		destination bool
	}{{r.SourceAddress, false}, {r.DestinationAddress, true}} {
		if field.text == "" {
			continue
		}
		query := torchRequest{Interface: r.Interface, Address: field.text, IncludeNAT: r.IncludeNAT}
		expanded, err := resolveTorchNAT(c, query)
		if err != nil {
			return r, err
		}
		if field.destination {
			r.resolvedDestinations = append(r.resolvedDestinations, torchAddresses(expanded)...)
		} else {
			r.resolvedSources = append(r.resolvedSources, torchAddresses(expanded)...)
		}
		r.SharedPublicIP = r.SharedPublicIP || expanded.SharedPublicIP
		for _, mapping := range expanded.NATMappings {
			exists := false
			for _, old := range r.NATMappings {
				if old.Name == mapping.Name && old.PublicIP == mapping.PublicIP {
					exists = true
				}
			}
			if !exists {
				r.NATMappings = append(r.NATMappings, mapping)
			}
		}
	}
	if r.SourceAddress6 != "" {
		r.resolvedSources = append(r.resolvedSources, r.SourceAddress6)
	}
	if r.DestinationAddress6 != "" {
		r.resolvedDestinations = append(r.resolvedDestinations, r.DestinationAddress6)
	}
	if len(r.resolvedSources) > 128 || len(r.resolvedDestinations) > 128 {
		return r, errors.New("expanded source/destination filter exceeds 128 prefixes")
	}
	return prepareTorchMikroTik(r)
}
func prepareTorchMikroTik(r torchRequest) (torchRequest, error) {
	if err := validateTorchMikroTik(r); err != nil {
		return r, err
	}
	r.sourcePrefixes = nil
	r.destinationPrefixes = nil
	r.anyPrefixes = nil
	r.collectMask = 0
	r.ipProtocol, _ = torchProtocol(r.Protocol)
	r.anyPorts, _ = torchPortRanges(r.Ports)
	r.srcPorts, _ = torchPortRanges(r.SourcePorts)
	r.dstPorts, _ = torchPortRanges(r.DestinationPorts)
	if r.Port > 0 {
		r.anyPorts = append(r.anyPorts, torchPortRange{uint16(r.Port), uint16(r.Port)})
	}
	if r.MACAddress != "" {
		mac, _ := net.ParseMAC(r.MACAddress)
		r.canonicalMAC = mac.String()
	}
	if r.resolvedSources == nil {
		for _, text := range []string{r.SourceAddress, r.SourceAddress6} {
			if text != "" {
				r.resolvedSources = append(r.resolvedSources, text)
			}
		}
	}
	if r.resolvedDestinations == nil {
		for _, text := range []string{r.DestinationAddress, r.DestinationAddress6} {
			if text != "" {
				r.resolvedDestinations = append(r.resolvedDestinations, text)
			}
		}
	}
	for _, item := range []struct {
		texts  []string
		target *[]netip.Prefix
	}{{torchAddresses(r), &r.anyPrefixes}, {r.resolvedSources, &r.sourcePrefixes}, {r.resolvedDestinations, &r.destinationPrefixes}} {
		for _, text := range item.texts {
			p, _ := torchAddressPrefix(text)
			*item.target = append(*item.target, p)
		}
	}
	collect := r.Collect
	if collect == nil {
		collect = torchCollectNames
	}
	for _, field := range collect {
		for i, name := range torchCollectNames {
			if field == name {
				r.collectMask |= 1 << i
			}
		}
	}
	return r, nil
}
func torchAddressBPF(values []string, direction string) string {
	matches := []string{}
	for _, text := range values {
		kind := "host "
		if strings.Contains(text, "/") {
			kind = "net "
		}
		matches = append(matches, direction+kind+text)
	}
	if len(matches) == 0 {
		return ""
	}
	return "(" + strings.Join(matches, " or ") + ")"
}
func torchMikroTikFilter(r torchRequest, direction string) string {
	terms := []string{"len >= 0"}
	switch r.MACProtocol {
	case "ip":
		terms = append(terms, "ip")
	case "ipv6":
		terms = append(terms, "ip6")
	case "arp":
		terms = append(terms, "arp")
	}
	if r.ipProtocol >= 0 {
		protocol := fmt.Sprintf("(ip proto %d or ip6)", r.ipProtocol)
		if r.ipProtocol == 1 {
			protocol = "(icmp or icmp6)"
		}
		terms = append(terms, protocol)
	}
	src, dst := "src ", "dst "
	if direction == "out" {
		src, dst = dst, src
	}
	for _, item := range []struct {
		values    []string
		direction string
	}{{torchAddresses(r), ""}, {r.resolvedSources, src}, {r.resolvedDestinations, dst}} {
		if term := torchAddressBPF(item.values, item.direction); term != "" {
			terms = append(terms, term)
		}
	}
	if r.canonicalMAC != "" {
		terms = append(terms, "ether host "+r.canonicalMAC)
	}
	if r.DSCP != nil {
		n := *r.DSCP
		terms = append(terms, fmt.Sprintf("((ip and (ip[1] & 252) = %d) or (ip6 and (((ip6[0] & 15) << 2) | (ip6[1] >> 6)) = %d))", n<<2, n))
	}
	// IPv6 stays broad here to preserve extension-header traffic; exact protocol
	// and transport-port matching also runs on the bounded decoded capture.
	for _, item := range []struct {
		ranges    []torchPortRange
		direction string
	}{{r.anyPorts, ""}, {r.srcPorts, src}, {r.dstPorts, dst}} {
		if len(item.ranges) == 0 {
			continue
		}
		parts := []string{"ip6", "(not tcp and not udp)"}
		for _, p := range item.ranges {
			value := strconv.Itoa(int(p.first))
			kind := "port "
			if p.first != p.last {
				kind = "portrange "
				value += "-" + strconv.Itoa(int(p.last))
			}
			parts = append(parts, item.direction+kind+value)
		}
		terms = append(terms, "("+strings.Join(parts, " or ")+")")
	}
	plain := strings.Join(terms, " and ")
	tagged := plain
	untagged := plain
	if r.VLANID != nil {
		tagged = fmt.Sprintf("((ether[14:2] & 4095) = %d) and (%s)", *r.VLANID, plain)
		untagged = "len < 0"
	}
	return "(" + untagged + ") or (vlan and (" + tagged + ")) or (vlan and (" + tagged + "))"
}

type torchPacket struct {
	key                                    flowKey
	macProtocol, sourceMAC, destinationMAC string
	dscp                                   *uint8
	vlan                                   *uint16
}

func torchPacketDetails(packet []byte) (torchPacket, bool) {
	var result torchPacket
	if len(packet) < 14 {
		return result, false
	}
	result.sourceMAC = net.HardwareAddr(packet[6:12]).String()
	result.destinationMAC = net.HardwareAddr(packet[:6]).String()
	kind := binary.BigEndian.Uint16(packet[12:14])
	offset := 14
	for tags := 0; (kind == 0x8100 || kind == 0x88a8) && tags < 2; tags++ {
		if len(packet) < offset+4 {
			return result, false
		}
		if result.vlan == nil {
			id := binary.BigEndian.Uint16(packet[offset:offset+2]) & 4095
			result.vlan = &id
		}
		kind = binary.BigEndian.Uint16(packet[offset+2 : offset+4])
		offset += 4
	}
	switch kind {
	case 0x0800, 0x86dd:
		key, ok := packetFlow(packet)
		if !ok {
			return result, false
		}
		result.key = key
		dscp := uint8(0)
		if kind == 0x0800 {
			result.macProtocol = "ip"
			dscp = packet[offset+1] >> 2
		} else {
			result.macProtocol = "ipv6"
			dscp = ((packet[offset] & 15) << 2) | (packet[offset+1] >> 6)
		}
		result.dscp = &dscp
	case 0x0806:
		result.macProtocol = "arp"
		p := packet[offset:]
		if len(p) >= 28 && p[4] == 6 && p[5] == 4 && binary.BigEndian.Uint16(p[2:4]) == 0x0800 {
			result.key.source = netip.AddrFrom4([4]byte(p[14:18])).String()
			result.key.destination = netip.AddrFrom4([4]byte(p[24:28])).String()
		}
	default:
		result.macProtocol = fmt.Sprintf("0x%04x", kind)
	}
	return result, true
}
func torchPrefixMatches(prefixes []netip.Prefix, address string) bool {
	if len(prefixes) == 0 {
		return true
	}
	a, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
func torchPortMatches(ranges []torchPortRange, port uint16) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, p := range ranges {
		if port >= p.first && port <= p.last {
			return true
		}
	}
	return false
}
func torchPacketMatches(p torchPacket, r torchRequest) bool {
 if r.scopeFilter!=nil&&!r.scopeFilter.matches(p){return false}
	if r.MACProtocol != "" && r.MACProtocol != "all" && p.macProtocol != r.MACProtocol {
		return false
	}
	if r.ipProtocol >= 0 && (p.macProtocol != "ip" && p.macProtocol != "ipv6" || int(p.key.protocol) != r.ipProtocol && !(r.ipProtocol == 1 && p.key.protocol == 58)) {
		return false
	}
	if r.canonicalMAC != "" && p.sourceMAC != r.canonicalMAC && p.destinationMAC != r.canonicalMAC {
		return false
	}
	if r.VLANID != nil && (p.vlan == nil || int(*p.vlan) != *r.VLANID) {
		return false
	}
	if r.DSCP != nil && (p.dscp == nil || int(*p.dscp) != *r.DSCP) {
		return false
	}
	if !torchPrefixMatches(r.sourcePrefixes, p.key.source) || !torchPrefixMatches(r.destinationPrefixes, p.key.destination) {
		return false
	}
	if len(r.anyPrefixes) > 0 && !torchPrefixMatches(r.anyPrefixes, p.key.source) && !torchPrefixMatches(r.anyPrefixes, p.key.destination) {
		return false
	}
	if p.macProtocol == "ip" || p.macProtocol == "ipv6" {
		if p.key.protocol == 6 || p.key.protocol == 17 || p.key.protocol == 132 {
			if !torchPortMatches(r.srcPorts, p.key.sourcePort) || !torchPortMatches(r.dstPorts, p.key.destinationPort) {
				return false
			}
			if len(r.anyPorts) > 0 && !torchPortMatches(r.anyPorts, p.key.sourcePort) && !torchPortMatches(r.anyPorts, p.key.destinationPort) {
				return false
			}
		}
	}
	return true
}
func torchGroup(p torchPacket, r torchRequest) (flowKey, *torchFlow) {
	k := p.key
	has := func(bit uint) bool { return r.collectMask&(1<<bit) != 0 }
	if a, err := netip.ParseAddr(k.source); err == nil {
		if a.Is4() && !has(0) || a.Is6() && !has(2) {
			k.source = ""
		}
	}
	if a, err := netip.ParseAddr(k.destination); err == nil {
		if a.Is4() && !has(1) || a.Is6() && !has(3) {
			k.destination = ""
		}
	}
	if !has(5) {
		k.protocol = 0
	}
	if !has(6) {
		k.sourcePort = 0
		k.destinationPort = 0
	}
	if has(4) {
		k.macProtocol = p.macProtocol
	}
	if has(7) && p.vlan != nil {
		k.vlan = int(*p.vlan) + 1
	}
	if has(8) && p.dscp != nil {
		k.dscp = int(*p.dscp) + 1
	}
	f := &torchFlow{Source: k.source, Destination: k.destination, SourcePort: k.sourcePort, DestinationPort: k.destinationPort, MACProtocol: k.macProtocol}
	if has(5) && (p.macProtocol == "ip" || p.macProtocol == "ipv6") {
		f.Protocol = map[uint8]string{1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}[p.key.protocol]
		if f.Protocol == "" {
			f.Protocol = strconv.Itoa(int(p.key.protocol))
		}
	}
	if has(7) {
		f.VLANID = p.vlan
	}
	if has(8) {
		f.DSCP = p.dscp
	}
	f.ID = fmt.Sprintf("%q/%q/%d/%d/%d/%q/%d/%d", k.source, k.destination, k.protocol, k.sourcePort, k.destinationPort, k.macProtocol, k.vlan, k.dscp)
	return k, f
}
func readTorchMikroTikCapture(reader io.Reader, r torchRequest, direction string) (captureResult, error) {
	result := captureResult{flows: map[flowKey]*torchFlow{}}
	header := make([]byte, 24)
	if _, err := io.ReadFull(reader, header); err != nil {
		return result, errors.New("capture did not produce a pcap header")
	}
	var order binary.ByteOrder
	switch string(header[:4]) {
	case "\xd4\xc3\xb2\xa1", "\x4d\x3c\xb2\xa1":
		order = binary.LittleEndian
	case "\xa1\xb2\xc3\xd4", "\xa1\xb2\x3c\x4d":
		order = binary.BigEndian
	default:
		return result, errors.New("unsupported capture format")
	}
	if order.Uint32(header[20:24]) != 1 {
		return result, errors.New("Torch requires an Ethernet interface or VLAN")
	}
	record := make([]byte, 16)
	packet := make([]byte, 128)
	for result.packets < torchPacketLimit {
		if _, err := io.ReadFull(reader, record); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return result, errors.New("incomplete capture record")
		}
		size, wire := order.Uint32(record[8:12]), order.Uint32(record[12:16])
		if size > 128 || size > wire {
			return result, errors.New("invalid capture packet length")
		}
		if _, err := io.ReadFull(reader, packet[:size]); err != nil {
			return result, errors.New("incomplete captured packet")
		}
		result.packets++
		p, ok := torchPacketDetails(packet[:size])
		if !ok {
			continue
		}
		if direction == "out" {
			p.key.source, p.key.destination = p.key.destination, p.key.source
			p.key.sourcePort, p.key.destinationPort = p.key.destinationPort, p.key.sourcePort
			p.sourceMAC, p.destinationMAC = p.destinationMAC, p.sourceMAC
		}
		if !torchPacketMatches(p, r) {
			continue
		}
		result.bytes += uint64(wire)
		result.matched++
		key, candidate := torchGroup(p, r)
		flow := result.flows[key]
		if flow == nil {
			if len(result.flows) >= torchFlowLimit {
				result.overflow++
				continue
			}
			flow = candidate
			result.flows[key] = flow
		}
		flow.RxBytes += uint64(wire)
		flow.RxPackets++
		flow.Packets++
	}
	result.limited = result.packets >= torchPacketLimit
	return result, nil
}

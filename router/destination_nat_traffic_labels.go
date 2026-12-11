package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const destinationTrafficTable = "natdeck_dnat_traffic"
const destinationTrafficOwner = "Managed by FIBER Destination NAT traffic"

// A reserved upper-label slot is independent of conntrack/packet routing marks.
// Preserve bits 0..31. Numeric NFT label literals denote bit indices.
func dnatLabelBits(first, last int) string {
	parts := []string{}
	for bit := first; bit <= last; bit++ {
		parts = append(parts, strconv.Itoa(bit))
	}
	return "(" + strings.Join(parts, " | ") + ")"
}
func dnatZeroLabel() string { return "(0 & 1)" }
func destinationNATSeriesID(r DestinationNATRule) string {
	raw, _ := json.Marshal(r)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for _, key := range []string{"disabled", "comment", "prefixComments", "sourceASNPrefixes", "destinationASNPrefixes", "sourceASNResolvedAt", "destinationASNResolvedAt", "sources", "destinations"} {
		delete(fields, key)
	}
	// Legacy rules store direct sources/destinations without static-list fields.
	if len(r.SourceAddressLists) == 0 && len(r.SourceStaticSubnets) == 0 {
		fields["sources"] = r.Sources
	}
	if len(r.DestinationAddressLists) == 0 && len(r.DestinationStaticSubnets) == 0 {
		fields["destinations"] = r.Destinations
	}
	raw, _ = json.Marshal(fields)
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("d%x", sum[:7])
}
func destinationNATLabelCode(r DestinationNATRule) string {
	id := destinationNATSeriesID(r)
	value, _ := strconv.ParseUint(id[1:], 16, 64)
	return dnatLabelCode(value)
}
func dnatLabelCode(value uint64) string {
	parts := []string{}
	for bit := 0; bit < 56; bit++ {
		if value&(uint64(1)<<bit) != 0 {
			parts = append(parts, strconv.Itoa(bit+32))
		}
	}
	magic := uint32(0x46444e41)
	for bit := 0; bit < 32; bit++ {
		if magic&(uint32(1)<<bit) != 0 {
			parts = append(parts, strconv.Itoa(bit+96))
		}
	}
	return "(" + strings.Join(parts, " | ") + ")"
}
func destinationNATLabelSet(r DestinationNATRule) string {
	return "ct label set (ct label & " + dnatLabelBits(0, 31) + ") | " + destinationNATLabelCode(r)
}
func dnatSetCode(code string) string {
	return "ct label set (ct label & " + dnatLabelBits(0, 31) + ") | " + code
}
func dnatCounterGeneration(a, b uint64) int {
	var raw [16]byte
	binary.BigEndian.PutUint64(raw[:8], a)
	binary.BigEndian.PutUint64(raw[8:], b)
	h := sha256.Sum256(raw[:])
	return int(binary.BigEndian.Uint32(h[:4]) & 0x7fffffff)
}

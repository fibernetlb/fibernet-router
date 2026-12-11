package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const sourceTrafficTable = "natdeck_snat_traffic"
const sourceTrafficOwner = "Managed by FIBER Source NAT traffic"

func sourceNATSeriesID(r SourceNATRule) string {
	raw, _ := json.Marshal(r)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for _, key := range []string{"disabled", "comment", "prefixComments", "sourceASNPrefixes", "destinationASNPrefixes", "sourceASNResolvedAt", "destinationASNResolvedAt", "source", "sources", "destinations", "routingPriority"} {
		delete(fields, key)
	}
	if len(r.SourceAddressLists) == 0 && len(r.SourceStaticSubnets) == 0 && len(r.SourceASNs) == 0 {
		fields["sources"] = sourceNATSources(r)
	}
	if len(r.DestinationAddressLists) == 0 && len(r.DestinationStaticSubnets) == 0 && len(r.DestinationASNs) == 0 {
		fields["destinations"] = r.Destinations
	}
	raw, _ = json.Marshal(fields)
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("s%x", sum[:7])
}
func sourceTrafficCode(id string) uint32 {
	value, _ := strconv.ParseUint(strings.TrimPrefix(id, "s"), 16, 64)
	code := uint32(value)
	if code == 0 {
		return 1
	}
	return code
}
func sourceLabelCode(id string) string { return sourceCodeLiteral(sourceTrafficCode(id)) }
func sourceNATTagChain(r SourceNATRule) string {
	id := sourceNATSeriesID(r)
	// Only claim an empty lower slot. Foreign labels are kept, and SNAT still
	// executes for those connections; their traffic remains Unassigned.
	return fmt.Sprintf(" chain t_%s {\n ct label & %s == %s ct label set (ct label & %s) | %s\n return\n }\n", id, dnatLabelBits(0, 31), dnatZeroLabel(), dnatLabelBits(32, 127), sourceLabelCode(id))
}
func validateSourceTrafficCodes(c Config) error {
	used := map[uint32]string{}
	for _, r := range c.SourceNATRules {
		id := sourceNATSeriesID(r)
		for _, code := range []uint32{sourceTrafficCode(id), sourceRecoveryCode(id)} {
			if previous, ok := used[code]; ok {
				return fmt.Errorf("source NAT telemetry identity collision between %q and %q; rename one rule", previous, r.Name)
			}
			used[code] = r.Name
		}
	}
	return nil
}

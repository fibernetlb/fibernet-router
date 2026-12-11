package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

type SourceNATRule struct {
	AnyIngress bool     `json:"anyIngress,omitempty"`
	Ingresses  []string `json:"ingresses,omitempty"`
	TransportMatch
	ASNMatch
	Destinations    []string `json:"destinations,omitempty"`
	NextHop         string   `json:"nextHop,omitempty"`
	RoutingVRF      string   `json:"routingVRF,omitempty"`
	RoutingPriority int      `json:"routingPriority,omitempty"`
	Name            string   `json:"name"`
	Source          string   `json:"source,omitempty"`
	Sources         []string `json:"sources,omitempty"`
	PublicIP        string   `json:"publicIP"`
	Ingress         string   `json:"ingress"`
	Egress          []string `json:"egress"`
	Disabled        bool     `json:"disabled,omitempty"`
}

const sourceNATTable = "natdeck_snat"
const sourceNATOwner = "Managed by Natdeck source NAT"

type sourceNATCounter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}
type sourceNATCounterDocument struct {
	NFT []struct {
		Rule *struct {
			Comment string `json:"comment"`
			Expr    []struct {
				Counter *sourceNATCounter `json:"counter"`
			} `json:"expr"`
		} `json:"rule"`
	} `json:"nftables"`
}

// Existing saved rules retain their single source until edited.
func sourceNATSources(r SourceNATRule) []string {
	if len(r.Sources) > 0 {
		return r.Sources
	}
	if r.Source != "" {
		return []string{r.Source}
	}
	return nil
}
func validateSourceNAT(c Config) error {
	c = sourceNATPositionConfig(c)
	if len(c.SourceNATRules) > 128 {
		return errors.New("at most 128 source NAT rules")
	}
	names := map[string]bool{}
	for i, r := range c.SourceNATRules {
		if err := validateTransportMatch(r.TransportMatch); err != nil {
			return fmt.Errorf("source NAT rule %q: %w", r.Name, err)
		}
		if err := validateASNMatch(r.ASNMatch); err != nil {
			return err
		}
		if len(r.DestinationASNs) > 0 && len(r.Destinations) == 0 {
			return errors.New("resolve destination ASNs into nonempty IPv4 subnets before saving")
		}
		sources := sourceNATSources(r)
		if anySource(sources) && !hasSourceExclusions(c, r.ASNMatch) {
			return fmt.Errorf("source NAT rule %q: Any source (0.0.0.0/0) requires an enabled source exclusion subnet or address list", r.Name)
		}
		if r.Name == "" || !validVLANLabel(r.Name) || names[r.Name] || strings.TrimSpace(r.Name) != r.Name || (!r.AnyIngress && !validIngressNames(r.Ingress, r.Ingresses)) || len(r.Egress) == 0 || len(r.Egress) > 64 || len(sources) == 0 || len(sources) > 8192 {
			return errors.New("source NAT requires a unique name, 1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“8192 client source subnets, ingress and 1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“64 egress interfaces")
		}
		if r.AnyIngress && (r.Ingress != "" || len(r.Ingresses) > 0 || r.RoutingVRF != "" || r.NextHop != "") {
			return errors.New("Any ingress is available for NAT-only rules; leave client ingress, routing VRF and next hop empty")
		}
		if r.Source != "" && len(r.Sources) > 0 {
			return errors.New("use either legacy source or the source subnet list, not both")
		}
		names[r.Name] = true
		if len(r.Destinations) > 8192 {
			return errors.New("source NAT supports at most 8192 destination subnets")
		}
		destSeen := map[string]bool{}
		for _, d := range r.Destinations {
			if !prefix(d, false) || destSeen[d] {
				return errors.New("source NAT destinations must be unique canonical IPv4 subnets")
			}
			destSeen[d] = true
		}
		if r.RoutingVRF != "" {
			if _, ok := configuredVRF(c, r.RoutingVRF); !ok || len(r.Destinations) == 0 || r.RoutingPriority < 1 || r.RoutingPriority > 65535 {
				return errors.New("route and NAT rule needs an existing VRF, destination subnets and priority 1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“65535")
			}
			for _, iface := range r.Egress {
				if interfaceRoutingVRF(c, iface) != r.RoutingVRF {
					return errors.New("route and NAT Internet interfaces must belong to the selected VRF")
				}
			}
		} else if r.NextHop == "" && r.RoutingPriority != 0 {
			return errors.New("source NAT routing priority requires a routing VRF")
		}
		if r.NextHop != "" {
			if !ipv4(r.NextHop) || len(r.Egress) != 1 || len(r.Destinations) == 0 || r.RoutingPriority < 1 || r.RoutingPriority > 65535 {
				return errors.New("a custom next hop requires a unicast IPv4 gateway, one egress interface, destination subnets and routing priority 1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“65535")
			}
			if interfaceRoutingVRF(c, r.Egress[0]) != r.RoutingVRF {
				return errors.New("next-hop egress must belong to the selected routing context")
			}
		}
		public, err := sourceNATPublicPrefix(r.PublicIP)
		if err != nil || !validSourceNATPublic(public) {
			return errors.New("source NAT public address must be a public unicast IPv4 address or canonical public IPv4 pool")
		}
		networks := []netip.Prefix{}
		for _, text := range sources {
			if !prefix(text, false) {
				return fmt.Errorf("source NAT rule %q has invalid client source %q; enter a canonical IPv4 CIDR", r.Name, text)
			}
			source, _ := netip.ParsePrefix(text)
			for _, prior := range networks {
				if source.Overlaps(prior) {
					return errors.New("source NAT client subnet list cannot contain duplicates or overlaps")
				}
			}
			networks = append(networks, source)
			for _, ip := range protectedIPs {
				a, _ := netip.ParseAddr(ip)
				if (source.Bits() != 0 && source.Contains(a)) || public.Contains(a) {
					return errors.New("source NAT cannot include protected management addresses")
				}
			}
		}
		seen := map[string]bool{}
		for _, iface := range r.Egress {
			if !validIface(iface) || containsIngress(r.Ingress, r.Ingresses, iface) || seen[iface] {
				return errors.New("source NAT egress interfaces must be unique and different from ingress")
			}
			seen[iface] = true
		}
		if !r.Disabled {
			if c.NAT.Enabled || c.NAT.FlowOffload {
				return errors.New("disable legacy NAT and software flow offload before enabling source NAT rules")
			}
			for _, old := range c.SourceNATRules[:i] {
				if old.Disabled || !sourceIngressOverlap(old, r) {
					continue
				}
				// Explicit combined-rule priorities resolve shared matches exactly as PBR
				// does. Other rules use their saved order; identical matches remain rejected.
				if (old.RoutingVRF != "" || old.NextHop != "") && (r.RoutingVRF != "" || r.NextHop != "") && old.RoutingPriority != r.RoutingPriority {
					continue
				}
				sharedEgress := ""
				for _, iface := range old.Egress {
					if seen[iface] {
						sharedEgress = iface
						break
					}
				}
				if sharedEgress == "" || !sourceNATDestinationsOverlap(old, r) || !sourceNATSameMatches(old, r) {
					continue
				}
				for _, text := range sourceNATSources(old) {
					p, _ := netip.ParsePrefix(text)
					for _, source := range networks {
						if source.Overlaps(p) {
							return fmt.Errorf("source NAT rules %q and %q overlap on client ingress %s and Internet interface %s", old.Name, r.Name, r.Ingress, sharedEgress)
						}
					}
				}
			}
		}
	}
	return validateSourceTrafficCodes(c)
}

func sourceNATNFT(c Config) string {
	identities := map[string]SourceNATRule{}
	for _, r := range c.SourceNATRules {
		identities[r.Name] = r
	}
	c = resolveAddressListMatches(c)
	if len(c.SourceNATRules) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s {\n comment %s\n", sourceNATTable, strconv.Quote(sourceNATOwner))
	var tagChains, matches strings.Builder
	inactiveReturns := inactiveReturnPolicies(c)
	for _, r := range orderedSourceNATRules(c) {
		r.ASNMatch = protectAnySource(resolvedMatchExclusions(c, r.ASNMatch), sourceNATSources(r))
		if r.Disabled || !sourceIngressAvailable(c, r) || inactiveReturns[r.Name] != "" {
			continue
		}
		outputs := []string{}
		for _, iface := range r.Egress {
			if interfaceAvailable(c, iface) {
				outputs = append(outputs, strconv.Quote(iface))
			}
		}
		sources := sourceNATSources(r)
		match := strings.Join(sources, ", ")
		if len(sources) > 1 {
			match = "{ " + match + " }"
		}
		destination := subnetExclusionsNFT(r.ASNMatch) + transportNFT(r.TransportMatch, false)
		if len(r.Destinations) > 0 {
			destination += " ip daddr { " + strings.Join(r.Destinations, ", ") + " }"
		}
		if len(outputs) > 0 {
			ingress := ingressMatchNFT(c, r.Ingress, r.Ingresses)
			if r.AnyIngress {
				ingress = "meta iif != 0"
			}
			tagChains.WriteString(sourceNATTagChain(identities[r.Name]))
			fmt.Fprintf(&matches, "  %s ip saddr %s%s oifname { %s } jump t_%s comment %s\n", ingress, match, destination, strings.Join(outputs, ", "), sourceNATSeriesID(identities[r.Name]), strconv.Quote("FIBER SNAT traffic "+sourceNATSeriesID(identities[r.Name])))
			fmt.Fprintf(&matches, "  %s ip saddr %s%s oifname { %s } counter snat to %s comment %s\n", ingress, match, destination, strings.Join(outputs, ", "), sourceNATPublicTarget(r.PublicIP), strconv.Quote(r.Name))
		}
	}
	b.WriteString(tagChains.String())
	b.WriteString(" chain postrouting {\n  type nat hook postrouting priority srcnat - 1; policy accept;\n")
	b.WriteString(matches.String())
	b.WriteString(" }\n}\n")
	return b.String()
}

func (e *Engine) sourceNATExisting() (string, bool, error) {
	out, err := e.Run(cmd("nft", "-j", "list", "tables"))
	if err != nil {
		return "", false, err
	}
	var tables struct {
		NFT []struct {
			Table *struct{ Family, Name string } `json:"table"`
		} `json:"nftables"`
	}
	if err = json.Unmarshal([]byte(out), &tables); err != nil || tables.NFT == nil {
		return "", false, errors.New("cannot inspect source NAT table ownership")
	}
	exists := false
	for _, entry := range tables.NFT {
		if entry.Table != nil && entry.Table.Family == "ip" && entry.Table.Name == sourceNATTable {
			exists = true
		}
	}
	if !exists {
		return "", false, nil
	}
	raw, err := e.Run(cmd("nft", "-j", "list", "table", "ip", sourceNATTable))
	if err != nil {
		return "", false, err
	}
	var doc struct {
		NFT []struct {
			Table *struct{ Family, Name, Comment string } `json:"table"`
		} `json:"nftables"`
	}
	if err = json.Unmarshal([]byte(raw), &doc); err != nil {
		return "", false, err
	}
	owned := false
	for _, row := range doc.NFT {
		if row.Table != nil && row.Table.Name == sourceNATTable && row.Table.Family == "ip" && row.Table.Comment == sourceNATOwner {
			owned = true
		}
	}
	if !owned {
		return "", false, errors.New("source NAT table belongs to another application")
	}
	text, err := e.Run(cmd("nft", "list", "table", "ip", sourceNATTable))
	return text, true, err
}

func (e *Engine) sourceNATSteps(c Config, force bool) ([]Step, error) {
	if !force && sourceNATNFT(c) == sourceNATNFT(e.Current) {
		return nil, nil
	}
	old, exists, err := e.sourceNATExisting()
	if err != nil {
		return nil, err
	}
	next := sourceNATNFT(c)
	batch := next
	if exists {
		batch = "delete table ip " + sourceNATTable + "\n" + batch
	}
	if batch == "" {
		return nil, nil
	}
	if _, err = e.Run(Command{Args: []string{"nft", "--check", "-f", "-"}, Input: batch}); err != nil {
		return nil, fmt.Errorf("source NAT validation: %w", err)
	}
	undo := old
	if next != "" {
		undo = "delete table ip " + sourceNATTable + "\n" + undo
	}
	return []Step{{"Update source NAT mappings", Command{Args: []string{"nft", "-f", "-"}, Input: batch}, Command{Args: []string{"nft", "-f", "-"}, Input: undo}}}, nil
}

func (s *Server) sourceNATAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/source-nat/status" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	statusConfig := s.Engine.Current
	if s.Engine.Pending != nil {
		statusConfig = s.Engine.Pending.Proposed
	}
	inactive := inactiveReturnPolicies(statusConfig)
	if s.Demo || len(s.Engine.Current.SourceNATRules) == 0 {
		reply(w, map[string]any{"available": !s.Demo, "cleanup": s.Engine.LastNATCleanup, "inactive": inactive, "counters": map[string]any{}})
		return true
	}
	out, err := s.Engine.Run(cmd("nft", "-j", "list", "table", "ip", sourceNATTable))
	if err != nil {
		reply(w, map[string]any{"available": false, "cleanup": s.Engine.LastNATCleanup, "inactive": inactive, "counters": map[string]any{}})
		return true
	}
	var doc sourceNATCounterDocument
	if json.Unmarshal([]byte(out), &doc) != nil {
		fail(w, 503, errors.New("cannot read source NAT counters"))
		return true
	}
	counts := map[string]sourceNATCounter{}
	for _, row := range doc.NFT {
		if row.Rule != nil {
			for _, expr := range row.Rule.Expr {
				if expr.Counter != nil {
					counts[row.Rule.Comment] = *expr.Counter
				}
			}
		}
	}
	reply(w, map[string]any{"available": true, "cleanup": s.Engine.LastNATCleanup, "inactive": inactive, "counters": counts})
	return true
}

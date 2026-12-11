package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Independent download caps. The existing adaptive profile remains the fallback;
// these ordered matches override its class selection without changing NAT/PBR.
type QoSTrafficRule struct {
	QoSPriorityRule
	ID                int      `json:"id"`
	Provider          string   `json:"provider"`
	ProviderContext   string   `json:"-"`
	Client            string   `json:"client"`
	WireOSReturns     []string `json:"wireOSReturns"`
	MinimumMbps       float64  `json:"minimumMbps"`
	MaximumMbps       float64  `json:"maximumMbps"`
	Priority          int      `json:"priority"`
	TotalMbps         float64  `json:"totalMbps"`
	ActivationPercent int      `json:"activationPercent"`
	Slot              int      `json:"slot"`
	Group             int      `json:"group"`
}

const qosRulesTable = "fiber_qos_rules"
const qosRulesOwner = "Managed by FIBER QoS rules"

func qosRuleClass(r QoSTrafficRule) string { return fmt.Sprintf("7100:%x", 0x2000+qosSlot(r)) }
func validateQoSTrafficRules(rows []QoSTrafficRule) error {
	ids := map[int]bool{}
	names := map[string]bool{}
	for _, r := range rows {
		if r.ID < 1 || int64(r.ID) > 9007199254740991 || ids[r.ID] || names[r.Name] {
			return errors.New("QoS rules need unique IDs and names")
		}
		ids[r.ID] = true
		names[r.Name] = true
		match := r.QoSPriorityRule
		protocol, _ := transportProtocol(match.Protocol)
		if protocol == "" && len(match.SourceStaticSubnets)+len(match.DestinationStaticSubnets)+len(match.SourceASNs)+len(match.DestinationASNs)+len(match.SourceAddressLists)+len(match.DestinationAddressLists)+len(match.SourceExcludedSubnets)+len(match.DestinationExcludedSubnets)+len(match.SourceExcludedAddressLists)+len(match.DestinationExcludedAddressLists) == 0 {
			match.SourceStaticSubnets = []string{"0.0.0.0/0"}
		}
		if err := validateQoSPriorityRules([]QoSPriorityRule{match}); err != nil {
			return err
		}
		if !qosInterface.MatchString(r.Provider) || !qosInterface.MatchString(r.Client) || r.Provider == r.Client {
			return errors.New("choose different Internet and client interfaces")
		}
		if r.MinimumMbps < 0.000001 || qosMaximum(r) < r.MinimumMbps || qosMaximum(r) > 100000 || qosTotal(r) < 1 || qosTotal(r) > 100000 || qosThreshold(r) < 20 || qosThreshold(r) > 95 || r.Priority < 0 || r.Priority > 7 {
			return errors.New("choose a positive minimum, a maximum within the total bandwidth, total 1–100000 Mbps and activation 20–95%")
		}
		if len(r.WireOSReturns) > 8 {
			return errors.New("at most eight WireOS return interfaces")
		}
		seen := map[string]bool{r.Provider: true, r.Client: true}
		for _, name := range r.WireOSReturns {
			if !qosInterface.MatchString(name) || seen[name] {
				return errors.New("WireOS interfaces must be distinct")
			}
			seen[name] = true
		}
	}
	return validateQoSBudgets(rows)
}
func qosTrafficReplyMatch(r QoSPriorityRule) string {
	out := ""
	for _, s := range []struct {
		field    string
		rows     []string
		negative bool
	}{{"daddr", r.SourceStaticSubnets, false}, {"saddr", r.DestinationStaticSubnets, false}, {"daddr", r.SourceExcludedSubnets, true}, {"saddr", r.DestinationExcludedSubnets, true}} {
		if len(s.rows) > 0 {
			op := ""
			if s.negative {
				op = "!= "
			}
			out += " ip " + s.field + " " + op + "{ " + strings.Join(s.rows, ", ") + " }"
		}
	}
	return out + transportNFT(r.TransportMatch, true) + qosExcludedPortsNFT(r)
}
func resolvedQoSTrafficRules(rows []QoSTrafficRule, c Config) ([]QoSTrafficRule, error) {
	out := append([]QoSTrafficRule(nil), rows...)
	for i := range out {
		r := &out[i]
		p, err := resolveQoSPriority(QoSProfile{PriorityRules: []QoSPriorityRule{r.QoSPriorityRule}}, c)
		if err != nil {
			return nil, err
		}
		r.QoSPriorityRule = p.PriorityRules[0]
	}
	return out, nil
}
func qosRuleTracksWireOS(r QoSTrafficRule) bool {
	protocol, _ := transportProtocol(r.Protocol)
	return len(r.WireOSReturns) > 0 && (protocol == "" || strings.Contains(","+protocol+",", ",tcp,"))
}
func qosTrafficNFT(rows []QoSTrafficRule, exists bool) string {
	var b strings.Builder
	if exists {
		fmt.Fprintf(&b, "delete table inet %s\n", qosRulesTable)
	}
	enabled := 0
	providers := map[string]int{}
	providerNames := []string{}
	for _, r := range rows {
		if !r.Disabled {
			enabled++
			if len(r.WireOSReturns) > 0 && providers[r.Provider] == 0 {
				providerNames = append(providerNames, r.Provider)
				providers[r.Provider] = len(providerNames)
			}
		}
	}
	if enabled == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n comment %q\n", qosRulesTable, qosRulesOwner)
	capacity := 262144
	if len(providers) > 0 {
		capacity /= len(providers)
	}
	for _, provider := range providerNames {
		fmt.Fprintf(&b, " set wireos_%d { type ipv4_addr . inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 120s; gc-interval 30s; size %d; }\n", providers[provider], capacity)
	}
	b.WriteString(" chain remember { type filter hook prerouting priority -97; policy accept;\n")
	// One bounded flow set/update per provider, shared by all its matching rules.
	for _, provider := range providerNames {
		fmt.Fprintf(&b, " iifname %q meta nfproto ipv4 meta mark 0x50425201 meta l4proto tcp update @wireos_%d { ip saddr . tcp sport . ip daddr . tcp dport timeout 120s } counter;\n", provider, providers[provider])
	}
	b.WriteString(" }\n chain download { type filter hook forward priority 299; policy accept; meta nfproto != ipv4 return;\n")
	for _, r := range rows {
		if r.Disabled {
			continue
		}
		match := qosTrafficReplyMatch(r.QoSPriorityRule)
		class := fmt.Sprintf("0x7100%04x", 0x2000+qosSlot(r))
		fmt.Fprintf(&b, " iifname %s oifname %q%s counter meta priority set %s return comment %q;\n", qosProviderSelector(r.Provider, r.ProviderContext), r.Client, match, class, r.Name)
		if qosRuleTracksWireOS(r) {
			names := []string{}
			for _, name := range r.WireOSReturns {
				names = append(names, fmt.Sprintf("%q", name))
			}
			fmt.Fprintf(&b, " iifname { %s } oifname %q meta l4proto tcp ip saddr . tcp sport . ip daddr . tcp dport @wireos_%d%s counter meta priority set %s return comment %q;\n", strings.Join(names, ", "), r.Client, providers[r.Provider], match, class, r.Name)
		}
	}
	// Unmatched traffic shares the same provider budget instead of bypassing it.
	for _, g := range qosBudgetGroups(rows) {
		class := fmt.Sprintf("0x7100%04x", 0xa000+g.Group)
		fmt.Fprintf(&b, " iifname %s oifname %q counter meta priority set %s return comment %q;\n", qosProviderSelector(g.Provider, g.Context), g.Client, class, "Provider shared fallback")
		if len(g.Returns) > 0 {
			names := []string{}
			for _, name := range g.Returns {
				names = append(names, fmt.Sprintf("%q", name))
			}
			fmt.Fprintf(&b, " iifname { %s } oifname %q meta l4proto tcp ip saddr . tcp sport . ip daddr . tcp dport @wireos_%d counter meta priority set %s return;\n", strings.Join(names, ", "), g.Client, providers[g.Provider], class)
		}
	}
	b.WriteString(" }\n}\n")
	return b.String()
}
func (s *Server) loadQoSTrafficRules() ([]QoSTrafficRule, []byte, error) {
	raw, err := os.ReadFile(filepath.Join(s.Engine.Dir, "qos-rules.json"))
	if os.IsNotExist(err) {
		return []QoSTrafficRule{}, []byte("[]"), nil
	}
	if err != nil {
		return nil, nil, err
	}
	var rows []QoSTrafficRule
	if err = json.Unmarshal(raw, &rows); err != nil {
		return nil, nil, errors.New("QoS rules file is unreadable; preserved")
	}
	return rows, raw, validateQoSTrafficRules(rows)
}
func (s *Server) qosTrafficTableExists() (bool, error) {
	out, err := s.Engine.Run(cmd("nft", "-j", "list", "tables"))
	if err != nil {
		return false, err
	}
	var doc struct {
		NFT []struct {
			Table struct{ Family, Name, Comment string }
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return false, errors.New("cannot inspect QoS rule table")
	}
	for _, row := range doc.NFT {
		if row.Table.Family == "inet" && row.Table.Name == qosRulesTable {
			out, err = s.Engine.Run(cmd("nft", "-j", "-t", "list", "table", "inet", qosRulesTable))
			if err != nil {
				return false, err
			}
			if json.Unmarshal([]byte(out), &doc) == nil {
				for _, v := range doc.NFT {
					if v.Table.Name == qosRulesTable && v.Table.Comment == qosRulesOwner {
						return true, nil
					}
				}
			}
			return false, errors.New("QoS rules table belongs to another configuration")
		}
	}
	return false, nil
}
func (s *Server) restoreQoSTrafficRules() {
	if s.Demo {
		return
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	rows, _, err := s.loadQoSTrafficRules()
	if err == nil {
		err = s.configureQoSTrafficRules(rows, rows)
	}
	if err != nil {
		s.QoSRulesError = err.Error()
		log.Printf("QoS rules restore: %v", err)
	} else {
		s.resetQoSRuleMonitor(rows)
	}
}
func (s *Server) qosTrafficRulesAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/qos/rules" {
		return false
	}
	var body struct {
		Revision string           `json:"revision"`
		Rules    []QoSTrafficRule `json:"rules"`
	}
	if r.Method == "POST" {
		if s.Demo {
			fail(w, 403, errors.New("read-only preview"))
			return true
		}
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(180 * time.Second))
		_ = controller.SetWriteDeadline(time.Now().Add(180 * time.Second))
		if err := decode(w, r, &body); err != nil {
			fail(w, 400, err)
			return true
		}
	}
	s.Engine.mu.Lock()
	locked := true
	defer func() {
		if locked {
			s.Engine.mu.Unlock()
		}
	}()
	rows, raw, err := s.loadQoSTrafficRules()
	if err != nil {
		fail(w, 503, err)
		return true
	}
	if r.Method == "POST" {
		if s.Demo {
			fail(w, 403, errors.New("read-only preview"))
			return true
		}
		if s.Engine.Pending != nil {
			fail(w, 409, errors.New("finish pending network changes first"))
			return true
		}
		if body.Revision != settingsRevision(raw) {
			fail(w, 409, errors.New("QoS rules changed; reload before saving"))
			return true
		}
		body.Rules, err = allocateQoSSlots(body.Rules, rows)
		if err != nil {
			fail(w, 400, err)
			return true
		}
		if err = validateQoSTrafficRules(body.Rules); err != nil {
			fail(w, 400, err)
			return true
		}
		err = s.configureQoSTrafficRules(body.Rules, rows)
		configured := err == nil
		if err == nil {
			err = saveTelemetryJSON(filepath.Join(s.Engine.Dir, "qos-rules.json"), body.Rules)
		}
		if err != nil {
			previous := rows
			if configured {
				previous = append(append([]QoSTrafficRule{}, rows...), body.Rules...)
			}
			undo := s.configureQoSTrafficRules(rows, previous)
			if undo != nil {
				s.QoSRulesError = "QoS rule rollback failed: " + undo.Error()
			}
			fail(w, 400, err)
			return true
		}
		s.QoSRulesError = ""
		s.resetQoSRuleMonitor(body.Rules)
		rows, raw, err = s.loadQoSTrafficRules()
		if err != nil {
			fail(w, 503, err)
			return true
		}
	} else if r.Method != "GET" {
		fail(w, 405, errors.New("use GET or POST"))
		return true
	}
	lists := []map[string]any{}
	for _, l := range s.Engine.Current.AddressLists {
		lists = append(lists, map[string]any{"name": l.Name, "disabled": l.Disabled, "subnets": []string{}, "subnetCount": len(l.Subnets)})
	}
	counters := map[string][]qosClassStat{}
	runtimeError := s.QoSRulesError
	if !s.Demo {
		for _, row := range rows {
			if row.Disabled {
				continue
			}
			if _, seen := counters[row.Client]; seen {
				continue
			}
			out, e := s.Engine.Run(cmd("tc", "-s", "class", "show", "dev", row.Client, "parent", qosHandle))
			if e != nil {
				runtimeError = e.Error()
				counters[row.Client] = nil
				continue
			}
			counters[row.Client], e = qosClassCounters(out)
			if e != nil {
				runtimeError = e.Error()
			}
		}
	}
	active, rates := s.qosRuleState()
	value := map[string]any{"active": active, "providerRates": rates, "rules": rows, "revision": settingsRevision(raw), "readOnly": s.Demo, "addressLists": lists, "counters": counters, "runtimeError": runtimeError}
	if r.Method == "GET" && r.URL.Query().Get("revision") == settingsRevision(raw) {
		delete(value, "rules")
		value["unchanged"] = true
	}
	s.Engine.mu.Unlock()
	locked = false
	replyDashboardConfig(w, r, value)
	return true
}

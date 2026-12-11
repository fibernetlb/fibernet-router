package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// QoS uses skb priority, never the packet or connection marks used by PBR.
// The LAN queue sees the private destination after reverse NAT. Unclassified
// providers use HTB's direct queue (default 0), outside the OGERO rate tree.
const qosHandle = "7100:"

type QoSProfile struct {
	Enabled           bool              `json:"enabled"`
	Provider          string            `json:"provider"`
	ProviderContext   string            `json:"-"`
	Client            string            `json:"client"`
	WireOSReturns     []string          `json:"wireOSReturns"`
	DownloadMbps      int               `json:"downloadMbps"`
	PurchasedMbps     int               `json:"purchasedMbps"`
	ActivationPercent int               `json:"activationPercent"`
	PriorityMbps      int               `json:"priorityMbps"`
	PrioritySubnets   []string          `json:"prioritySubnets"`
	PriorityRules     []QoSPriorityRule `json:"priorityRules,omitempty"`
	Comment           string            `json:"comment"`
}

func defaultQoS() QoSProfile {
	return QoSProfile{Provider: "enp130s0f1.3565", Client: "enp130s0f1.11", WireOSReturns: []string{}, PurchasedMbps: 200, ActivationPercent: 80, DownloadMbps: 195, PriorityMbps: 175, PrioritySubnets: []string{"100.100.100.0/22"}}
}

var qosInterface = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

func validateQoS(p QoSProfile) error {
	if !qosInterface.MatchString(p.Provider) || !qosInterface.MatchString(p.Client) || p.Provider == p.Client {
		return errors.New("choose different provider and client interfaces")
	}
	if len(p.WireOSReturns) > 8 {
		return errors.New("choose at most eight WireOS return interfaces")
	}
	seen := map[string]bool{p.Provider: true, p.Client: true}
	for _, name := range p.WireOSReturns {
		if !qosInterface.MatchString(name) || seen[name] {
			return errors.New("WireOS return interfaces must be distinct from provider and client")
		}
		seen[name] = true
	}
	if p.DownloadMbps < 2 || p.DownloadMbps > 10000 || p.PriorityMbps < 1 || p.PriorityMbps >= p.DownloadMbps {
		return errors.New("priority minimum must be positive and lower than the total download limit (2–10000 Mbps)")
	}
	if p.PurchasedMbps < p.DownloadMbps || p.PurchasedMbps > 10000 || p.ActivationPercent < 20 || p.ActivationPercent > 95 || p.PurchasedMbps*p.ActivationPercent >= p.DownloadMbps*100 {
		return errors.New("activation threshold must be below the download ceiling; choose 20–95% of the purchased bandwidth")
	}
	if (len(p.PrioritySubnets) == 0 && len(p.PriorityRules) == 0) || len(p.PrioritySubnets) > 256 {
		return errors.New("enter priority client subnets or priority rules (up to 256 client subnets)")
	}
	prefixes := map[string]bool{}
	for _, value := range p.PrioritySubnets {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() || prefixes[value] {
			return errors.New("enter unique canonical client IPv4 subnets, for example 100.100.100.0/22")
		}
		prefixes[value] = true
	}
	if err := validateQoSPriorityRules(p.PriorityRules); err != nil {
		return err
	}
	if len(p.Comment) > 512 {
		return errors.New("comment exceeds 512 characters")
	}
	return nil
}
func qosNFT(p QoSProfile, exists bool) string {
	var b strings.Builder
	if exists {
		b.WriteString("delete table inet fiber_qos\n")
	}
	if !p.Enabled {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet fiber_qos {\n comment %q\n", "Managed by FIBER QoS")
	if len(p.PrioritySubnets) > 0 {
		fmt.Fprintf(&b, " set priority_clients { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n", strings.Join(p.PrioritySubnets, ", "))
	}
	if len(p.WireOSReturns) > 0 {
		b.WriteString(" set wireos_downloads { type ipv4_addr . inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 120s; gc-interval 30s; size 262144; }\n")
		fmt.Fprintf(&b, " chain remember { type filter hook prerouting priority -98; policy accept; iifname %q meta nfproto ipv4 meta mark 0x50425201 meta l4proto tcp update @wireos_downloads { ip saddr . tcp sport . ip daddr . tcp dport timeout 120s } counter comment %q; }\n", p.Provider, "Remember OGERO download before WireOS")
	}
	b.WriteString(" chain classify {\n" + qosPriorityNFT(p) + " }\n")
	fmt.Fprintf(&b, " chain download { type filter hook forward priority 300; policy accept; meta nfproto != ipv4 return; oifname != %q return; meta priority 0x71002001-0x7100afff return; iifname %s goto classify;\n", p.Client, qosProviderSelector(p.Provider, p.ProviderContext))
	if len(p.WireOSReturns) > 0 {
		names := []string{}
		for _, name := range p.WireOSReturns {
			names = append(names, fmt.Sprintf("%q", name))
		}
		fmt.Fprintf(&b, " iifname { %s } meta l4proto tcp ip saddr . tcp sport . ip daddr . tcp dport @wireos_downloads goto classify;\n", strings.Join(names, ", "))
	}
	b.WriteString(" }\n}\n")
	return b.String()
}
func qosClassCommands(p QoSProfile, priority bool) []Command {
	high, normal, normalPriority := p.DownloadMbps*1000/2, p.DownloadMbps*1000-p.DownloadMbps*1000/2, 0
	if priority {
		high = p.PriorityMbps * 1000
		normal = (p.DownloadMbps - p.PriorityMbps) * 1000
		normalPriority = 7
	}
	out := []Command{}
	for _, c := range []struct {
		id, parent     string
		rate, priority int
	}{{"7100:1", qosHandle, p.DownloadMbps * 1000, 0}, {"7100:11", "7100:1", high, 0}, {"7100:12", "7100:1", normal, normalPriority}} {
		out = append(out, cmd("tc", "class", "replace", "dev", p.Client, "parent", c.parent, "classid", c.id, "htb", "rate", fmt.Sprint(c.rate)+"kbit", "ceil", fmt.Sprint(p.DownloadMbps)+"mbit", "burst", "32k", "cburst", "32k", "prio", fmt.Sprint(c.priority), "quantum", "1514"))
	}
	return out
}
func qosCommands(p QoSProfile, create bool) []Command {
	if !p.Enabled {
		return nil
	}
	dev := p.Client
	out := []Command{}
	if create {
		out = append(out, cmd("tc", "qdisc", "add", "dev", dev, "root", "handle", qosHandle, "htb", "default", "0", "direct_qlen", "1000"))
	}
	out = append(out, qosClassCommands(p, false)...)
	for _, leaf := range []string{"11", "12"} {
		out = append(out, cmd("tc", "qdisc", "replace", "dev", dev, "parent", "7100:"+leaf, "handle", "71"+leaf+":", "fq_codel", "limit", "2048", "target", "5ms", "interval", "100ms"))
	}
	return out
}
func (s *Server) loadQoS() (QoSProfile, []byte, error) {
	path := filepath.Join(s.Engine.Dir, "qos.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		p := defaultQoS()
		raw, _ = json.Marshal(p)
		return p, raw, nil
	}
	if err != nil {
		return QoSProfile{}, nil, err
	}
	var p QoSProfile
	if err = json.Unmarshal(raw, &p); err != nil {
		return p, nil, errors.New("QoS settings are unreadable; existing file preserved")
	}
	return p, raw, validateQoS(p)
}

type qosQueue struct {
	Kind   string `json:"kind"`
	Handle string `json:"handle"`
	Root   bool   `json:"root"`
}

func (s *Server) qosRoot(dev string) (string, error) {
	out, err := s.Engine.Run(cmd("tc", "-j", "qdisc", "show", "dev", dev))
	if err != nil {
		return "", err
	}
	var queues []qosQueue
	if json.Unmarshal([]byte(out), &queues) != nil {
		return "", errors.New("cannot inspect client interface queues")
	}
	for _, q := range queues {
		if q.Root {
			if q.Kind == "htb" && q.Handle == qosHandle {
				return "owned", nil
			}
			if q.Kind == "noqueue" && q.Handle == "0:" {
				return "empty", nil
			}
			return "", errors.New("client interface already has a queue; existing queues will not be replaced")
		}
	}
	return "empty", nil
}
func (s *Server) qosTableExists() (bool, error) {
	out, err := s.Engine.Run(cmd("nft", "-j", "list", "tables"))
	if err != nil {
		return false, err
	}
	var tables struct {
		NFTables []struct {
			Table struct{ Family, Name, Comment string } `json:"table"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &tables) != nil {
		return false, errors.New("cannot inspect QoS table ownership")
	}
	for _, row := range tables.NFTables {
		if row.Table.Family == "inet" && row.Table.Name == "fiber_qos" {
			out, err = s.Engine.Run(cmd("nft", "-j", "-t", "list", "table", "inet", "fiber_qos"))
			if err != nil {
				return false, err
			}
			if json.Unmarshal([]byte(out), &tables) == nil {
				for _, entry := range tables.NFTables {
					if entry.Table.Name == "fiber_qos" && entry.Table.Comment == "Managed by FIBER QoS" {
						return true, nil
					}
				}
			}
			return false, errors.New("fiber_qos belongs to another configuration; existing table preserved")
		}
	}
	return false, nil
}
func (s *Server) configureQoS(p QoSProfile) error {
	if err := validateQoS(p); err != nil {
		return err
	}
	exists, err := s.qosTableExists()
	if err != nil {
		return err
	}
	if !p.Enabled {
		if exists {
			if _, err = s.Engine.Run(Command{Args: []string{"nft", "-f", "-"}, Input: qosNFT(p, true)}); err != nil {
				return err
			}
		}
		root, err := s.qosRoot(p.Client)
		if err != nil {
			inventory, e := s.Engine.Run(cmd("ip", "-j", "link", "show"))
			var links []struct{ Ifname string }
			if e == nil && json.Unmarshal([]byte(inventory), &links) == nil {
				found := false
				for _, link := range links {
					if link.Ifname == p.Client {
						found = true
					}
				}
				if !found {
					return nil
				}
			}
			return err
		}
		_ = root
		// Removing the classifier sends all new traffic through HTB's unlimited
		// direct queue. Keep the working transmit qdisc attached: deleting a shared
		// live VLAN qdisc is unnecessary for disable and can disrupt other providers.
		return nil
	}
	for _, dev := range append([]string{p.Provider, p.Client}, p.WireOSReturns...) {
		out, e := s.Engine.Run(cmd("ip", "-j", "link", "show", "dev", dev))
		if e != nil {
			return e
		}
		var links []struct{ Flags []string }
		if json.Unmarshal([]byte(out), &links) != nil || len(links) != 1 {
			return errors.New("interface inventory unavailable")
		}
		up := false
		for _, flag := range links[0].Flags {
			if flag == "UP" {
				up = true
			}
		}
		if !up {
			return fmt.Errorf("interface %s is disabled", dev)
		}
	}
	root, err := s.qosRoot(p.Client)
	if err != nil {
		return err
	}
	providerContexts, err := s.qosProviderContexts([]string{p.Provider})
	if err != nil {
		return err
	}
	p.ProviderContext = providerContexts[p.Provider]
	resolved, err := resolveQoSPriority(p, s.Engine.Current)
	if err != nil {
		return err
	}
	rules := qosNFT(resolved, exists)
	if _, err = s.Engine.Run(Command{Args: []string{"nft", "-c", "-f", "-"}, Input: rules}); err != nil {
		return err
	}
	for _, command := range qosCommands(p, root != "owned") {
		if _, err = s.Engine.Run(command); err != nil {
			return err
		}
	}
	_, err = s.Engine.Run(Command{Args: []string{"nft", "-f", "-"}, Input: rules})
	return err
}
func (s *Server) restoreQoS() {
	if s.Demo {
		return
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	p, _, err := s.loadQoS()
	if s.UnifiedQoS {
		if p.Enabled {
			s.QoSRulesError = "Legacy QoS profile is enabled; migrate it before using unified rules"
		}
		return
	}
	if err == nil && p.Enabled {
		err = s.configureQoS(p)
	}
	s.QoS = &qosMonitor{Profile: p}
	if err != nil {
		s.QoS.LastError = err.Error()
		log.Printf("QoS restore: %v", err)
	}
}
func (s *Server) qosAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/qos" {
		return false
	}
	if r.Method != "GET" && r.Method != "POST" {
		fail(w, 405, errors.New("use GET or POST"))
		return true
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	profile, raw, err := s.loadQoS()
	if err != nil {
		fail(w, 503, err)
		return true
	}
	if r.Method == "POST" {
		if s.UnifiedQoS {
			fail(w, 410, errors.New("Use the unified QoS rules editor"))
			return true
		}
		if s.Demo {
			fail(w, 403, errors.New("read-only preview cannot apply QoS"))
			return true
		}
		if s.Engine.Pending != nil {
			fail(w, 409, errors.New("apply or roll back pending network settings first"))
			return true
		}
		var body struct {
			Revision string     `json:"revision"`
			Config   QoSProfile `json:"config"`
		}
		if err = decode(w, r, &body); err != nil {
			fail(w, 400, err)
			return true
		}
		if body.Revision != settingsRevision(raw) {
			fail(w, 409, errors.New("QoS settings changed; reload before applying"))
			return true
		}
		if err = validateQoS(body.Config); err != nil {
			fail(w, 400, err)
			return true
		}
		if profile.Enabled && (profile.Client != body.Config.Client || profile.Provider != body.Config.Provider) {
			fail(w, 400, errors.New("disable QoS before changing provider or client interfaces"))
			return true
		}
		previous := profile
		err = s.configureQoS(body.Config)
		if err == nil {
			err = saveTelemetryJSON(filepath.Join(s.Engine.Dir, "qos.json"), body.Config)
		}
		if err != nil {
			cleanup := body.Config
			cleanup.Enabled = false
			_, rootErr := s.qosRoot(cleanup.Client)
			var undo error
			if rootErr == nil {
				undo = s.configureQoS(cleanup)
			}
			if previous.Enabled {
				undo = errors.Join(undo, s.configureQoS(previous))
			}
			s.QoS = &qosMonitor{Profile: previous}
			if undo != nil {
				err = fmt.Errorf("%w; QoS rollback also failed: %v", err, undo)
				s.QoS.LastError = err.Error()
			}
			fail(w, 400, err)
			return true
		}
		profile, raw, err = s.loadQoS()
		if err != nil {
			fail(w, 503, err)
			return true
		}
		s.QoS = &qosMonitor{Profile: profile}
	}
	classes := json.RawMessage(`[]`)
	qdiscs := json.RawMessage(`[]`)
	runtimeError := ""
	if !s.Demo {
		if out, e := s.Engine.Run(cmd("tc", "-s", "class", "show", "dev", profile.Client, "parent", qosHandle)); e == nil {
			rows, parseErr := qosClassCounters(out)
			if parseErr != nil {
				runtimeError = parseErr.Error()
			} else {
				legacy := []qosClassStat{}
				for _, row := range rows {
					if row.Handle == "7100:1" || row.Handle == "7100:11" || row.Handle == "7100:12" {
						legacy = append(legacy, row)
					}
				}
				classes, _ = json.Marshal(legacy)
			}
		} else {
			runtimeError = e.Error()
		}
		if out, e := s.Engine.Run(cmd("tc", "-j", "-s", "qdisc", "show", "dev", profile.Client)); e == nil && json.Valid([]byte(out)) {
			qdiscs = json.RawMessage(out)
		} else if e != nil {
			runtimeError = e.Error()
		}
	}
	if s.QoS != nil && s.QoS.LastError != "" {
		runtimeError = s.QoS.LastError
	}
	lists := []map[string]any{}
	for _, list := range s.Engine.Current.AddressLists {
		lists = append(lists, map[string]any{"name": list.Name, "disabled": list.Disabled, "subnets": []string{}, "subnetCount": len(list.Subnets)})
	}
	reply(w, map[string]any{"addressLists": lists, "config": profile, "revision": settingsRevision(raw), "readOnly": s.Demo, "classes": classes, "qdiscs": qdiscs, "runtimeError": runtimeError, "adaptive": s.QoS})
	return true
}

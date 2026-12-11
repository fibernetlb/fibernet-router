package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const smartTable = "fiber_qos_smart"
const smartOwner = "Managed by FIBER demand priority"
const smartClass = "7100:1801"

type SmartQoSConfig struct {
	ProfileID      int               `json:"profileId,omitempty"`
	Name           string            `json:"name,omitempty"`
	NormalPriority *int              `json:"normalPriority,omitempty"`
	Enabled        bool              `json:"enabled"`
	Provider       string            `json:"provider"`
	Client         string            `json:"client"`
	WireOSReturns  []string          `json:"wireOSReturns"`
	PurchasedMbps  float64           `json:"purchasedMbps"`
	ShaperMbps     float64           `json:"shaperMbps"`
	RuleOrderByPosition bool `json:"ruleOrderByPosition,omitempty"`
	Rules          []QoSPriorityRule `json:"rules"`
}

func defaultSmartQoS() SmartQoSConfig {
	return SmartQoSConfig{Provider: "enp130s0f1.3565", Client: "enp130s0f1.11", WireOSReturns: []string{}, PurchasedMbps: 200, ShaperMbps: 195, Rules: []QoSPriorityRule{}}
}
func validateSmartQoS(p SmartQoSConfig) error {
	if p.ProfileID < 0 || p.ProfileID > smartProfileLimit || len(p.Name) > 64 || strings.ContainsAny(p.Name, "\r\n") || p.ProfileID > 0 && strings.TrimSpace(p.Name) == "" {
		return errors.New("QoS profile requires a valid name and ID")
	}
	if smartNormalPriority(p) < 0 || smartNormalPriority(p) > 7 {
		return errors.New("default traffic priority must be 0–7")
	}
	for _, r := range p.Rules {
		if r.Priority < 0 || r.Priority > 7 {
			return errors.New("rule priority must be 0–7")
		}
	}

	if !qosInterface.MatchString(p.Provider) || !qosInterface.MatchString(p.Client) || p.Provider == p.Client {
		return errors.New("choose different provider and client interfaces")
	}
	if math.IsNaN(p.PurchasedMbps) || math.IsInf(p.PurchasedMbps, 0) || math.IsNaN(p.ShaperMbps) || math.IsInf(p.ShaperMbps, 0) || p.PurchasedMbps < 1 || p.PurchasedMbps > 100000 || p.ShaperMbps < 1 || p.ShaperMbps > p.PurchasedMbps {
		return errors.New("set purchased capacity and a shaper from 1 Mbps up to that capacity")
	}
	seen := map[string]bool{p.Provider: true, p.Client: true}
	if len(p.WireOSReturns) > 8 {
		return errors.New("at most eight WireOS return interfaces")
	}
	for _, name := range p.WireOSReturns {
		if !qosInterface.MatchString(name) || seen[name] {
			return errors.New("select distinct WireOS return interfaces")
		}
		seen[name] = true
	}
	return validateQoSPriorityRules(p.Rules)
}
func (s *Server) loadSmartQoS() (SmartQoSConfig, []byte, error) {
	raw, err := os.ReadFile(filepath.Join(s.Engine.Dir, "qos-smart.json"))
	if os.IsNotExist(err) {
		p := defaultSmartQoS()
		raw, _ = json.Marshal(p)
		return p, raw, nil
	}
	if err != nil {
		return SmartQoSConfig{}, nil, err
	}
	var p SmartQoSConfig
	if json.Unmarshal(raw, &p) != nil {
		return p, nil, errors.New("smart QoS settings unreadable; preserved")
	}
	return p, raw, validateSmartQoS(p)
}
func smartNFT(p SmartQoSConfig, context string, exists bool) string {
	var b strings.Builder
	if exists {
		b.WriteString("delete table inet " + smartTable + "\n")
	}
	if !p.Enabled {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n comment %q\n", smartTable, smartOwner)
	if len(p.WireOSReturns) > 0 {
		fmt.Fprintf(&b, " set wireos_downloads { type ipv4_addr . inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 120s; gc-interval 30s; size 262144; }\n")
		fmt.Fprintf(&b, " chain remember { type filter hook prerouting priority -97; policy accept; iifname %q meta nfproto ipv4 meta mark 0x50425201 meta l4proto tcp update @wireos_downloads { ip saddr . tcp sport . ip daddr . tcp dport timeout 120s } counter; }\n", p.Provider)
	}
	b.WriteString(smartClassifyRules(p))
	fmt.Fprintf(&b, " chain download { type filter hook forward priority 298; policy accept; meta nfproto != ipv4 return; oifname != %q return; iifname %s goto %s;\n", p.Client, qosProviderSelector(p.Provider, context), smartProfileChain(p))
	if len(p.WireOSReturns) > 0 {
		names := []string{}
		for _, name := range p.WireOSReturns {
			names = append(names, fmt.Sprintf("%q", name))
		}
		fmt.Fprintf(&b, " iifname { %s } meta l4proto tcp ip saddr . tcp sport . ip daddr . tcp dport @wireos_downloads goto %s;\n", strings.Join(names, ", "), smartProfileChain(p))
	}
	b.WriteString(" }\n}\n")
	return b.String()
}
func smartCommands(p SmartQoSConfig) []Command {
	rate := fmt.Sprintf("%.6fmbit", p.ShaperMbps)
	major := smartProfileMajor(p)
	class := smartProfileClass(p)
	out := []Command{cmd("tc", "class", "replace", "dev", p.Client, "parent", qosHandle, "classid", class, "htb", "rate", rate, "ceil", rate, "burst", "16k", "cburst", "16k", "quantum", "1514"), cmd("tc", "qdisc", "replace", "dev", p.Client, "parent", class, "handle", fmt.Sprintf("%x:", major), "prio", "bands", "8", "priomap", "7", "7", "7", "7", "7", "7", "7", "7", "7", "7", "7", "7", "7", "7", "7", "7")}
	for i := 1; i <= 8; i++ {
		out = append(out, cmd("tc", "qdisc", "replace", "dev", p.Client, "parent", fmt.Sprintf("%x:%d", major, i), "handle", fmt.Sprintf("%x:", major+i), "cake", "unlimited", "besteffort", "dual-dsthost", "nat", "wash", "split-gso", "rtt", "100ms", "memlimit", "8mb"))
	}
	out = append(out, cmd("tc", "filter", "replace", "dev", p.Client, "parent", qosHandle, "protocol", "all", "pref", fmt.Sprint(smartProfilePref(p)), "handle", "1", "basic", "match", fmt.Sprintf("meta(priority mask 0xffff0000 eq 0x%04x0000)", major), "classid", class))
	out = append(out, cmd("tc", "filter", "replace", "dev", p.Client, "parent", qosHandle, "protocol", "all", "pref", fmt.Sprint(smartProfilePref(p)+1), "handle", "2", "basic", "match", fmt.Sprintf("meta(priority eq 0x%04x%04x)", major, smartNormalPriority(p)+1), "classid", class))
	return out
}
func (s *Server) smartTableExists() (bool, error) {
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
		return false, errors.New("cannot inspect QoS ownership")
	}
	for _, row := range doc.NFT {
		if row.Table.Family == "inet" && row.Table.Name == smartTable {
			out, err = s.Engine.Run(cmd("nft", "-j", "-t", "list", "table", "inet", smartTable))
			if err != nil {
				return false, err
			}
			if json.Unmarshal([]byte(out), &doc) == nil {
				for _, v := range doc.NFT {
					if v.Table.Name == smartTable && v.Table.Comment == smartOwner {
						return true, nil
					}
				}
			}
			return false, errors.New("smart QoS table belongs to another owner")
		}
	}
	return false, nil
}
func (s *Server) configureSmartQoS(p, old SmartQoSConfig, deferClassification ...bool) (returnErr error) {
	if err := validateSmartQoS(p); err != nil {
		return err
	}
	if p.Enabled && s.Engine.Current.NAT.FlowOffload {
		return errors.New("disable software flow offload before enabling priority queues")
	}
	if p.Enabled && old.Enabled && (old.Client != p.Client || old.Provider != p.Provider) {
		return errors.New("disable QoS before changing its interfaces")
	}
	if !p.Enabled && !old.Enabled {
		return nil
	}
	legacy, _, err := s.loadQoS()
	if err != nil {
		return err
	}
	rows, _, err := s.loadQoSTrafficRules()
	if err != nil {
		return err
	}
	if legacy.Enabled {
		return errors.New("remove legacy QoS first")
	}
	for _, r := range rows {
		if !r.Disabled {
			return errors.New("remove old QoS rules first")
		}
	}
	exists, err := s.smartTableExists()
	if err != nil {
		return err
	}
	skipNFT := len(deferClassification) > 0 && deferClassification[0]
	var compiled []SmartQoSConfig
	var contexts map[string]string
	if skipNFT {
		compiled, contexts, err = s.compileSmartRows([]SmartQoSConfig{p})
	} else {
		compiled, contexts, err = s.compiledSmartProfiles(&p)
	}
	if err != nil {
		return err
	}
	if p.Enabled {
		for _, name := range append([]string{p.Provider, p.Client}, p.WireOSReturns...) {
			out, err := s.Engine.Run(cmd("ip", "-j", "link", "show", "dev", name))
			if err != nil {
				return err
			}
			var links []struct{ Flags []string }
			if json.Unmarshal([]byte(out), &links) != nil || len(links) != 1 || !strings.Contains(" "+strings.Join(links[0].Flags, " ")+" ", " UP ") {
				return fmt.Errorf("interface %s is unavailable", name)
			}
		}
	}
	rules := smartMultiNFT(compiled, contexts, exists)
	if rules != "" {
		if _, err = s.Engine.Run(Command{Args: []string{"nft", "-c", "-f", "-"}, Input: rules}); err != nil {
			return err
		}
	}
	rootDev := p.Client
	if !p.Enabled && old.Enabled {
		rootDev = old.Client
	}
	root, err := s.qosRoot(rootDev)
	if err != nil {
		return err
	}
	// Only the owned leaf tree is removed on disable. The shared root is retained.
	if !p.Enabled {
		if rules != "" && !skipNFT {
			if _, err = s.Engine.Run(Command{Args: []string{"nft", "-f", "-"}, Input: rules}); err != nil {
				return err
			}
		}
		if old.Enabled {
			out, e := s.Engine.Run(cmd("tc", "filter", "show", "dev", old.Client, "parent", qosHandle))
			if e != nil {
				return e
			}
			filters := smartFilterPrefs(out)
			for i := 1; i <= 2; i++ {
				found := false
				found = filters[smartProfilePref(old)+i-1]
				if found {
					if _, err = s.Engine.Run(cmd("tc", "filter", "del", "dev", old.Client, "parent", qosHandle, "protocol", "all", "pref", fmt.Sprint(smartProfilePref(old)+i-1), "handle", fmt.Sprint(i), "basic")); err != nil {
						return err
					}
				}
			}
			out, e = s.Engine.Run(cmd("tc", "class", "show", "dev", old.Client, "parent", qosHandle))
			if e != nil {
				return e
			}
			if strings.Contains(out, "class htb "+smartProfileClass(old)+" ") {
				if _, err = s.Engine.Run(cmd("tc", "class", "del", "dev", old.Client, "classid", smartProfileClass(old))); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if !old.Enabled {
		out, err := s.Engine.Run(cmd("tc", "class", "show", "dev", p.Client, "parent", qosHandle))
		if err != nil {
			return err
		}
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 2 && fields[2] == smartProfileClass(p) {
				return errors.New("smart QoS class already exists outside this profile")
			}
		}
		out, err = s.Engine.Run(cmd("tc", "filter", "show", "dev", p.Client, "parent", qosHandle))
		if err != nil {
			return err
		}
		filters := smartFilterPrefs(out)
		for pref := range filters {
			if pref == smartProfilePref(p) || pref == smartProfilePref(p)+1 {
				return errors.New("smart QoS filter preference is already in use")
			}
		}
	}
	defer func() {
		if returnErr != nil && !old.Enabled {
			cleanup := p
			cleanup.Enabled = false
			if e := s.configureSmartQoS(cleanup, p); e != nil {
				returnErr = fmt.Errorf("%w; queue cleanup: %v", returnErr, e)
			}
		}
	}()
	if root == "empty" {
		if _, err = s.Engine.Run(cmd("tc", "qdisc", "add", "dev", p.Client, "root", "handle", qosHandle, "htb", "default", "0", "direct_qlen", "1000")); err != nil {
			return err
		}
	}
	for _, command := range smartCommands(p) {
		if _, err = s.Engine.Run(command); err != nil {
			return err
		}
	}
	if !skipNFT {
		_, err = s.Engine.Run(Command{Args: []string{"nft", "-f", "-"}, Input: rules})
	}
	return err
}
func (s *Server) restoreSmartQoS() {
	if s.Demo {
		return
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	rows, err := s.allSmartProfiles()
	if err != nil {
		s.SmartQoSError = err.Error()
		return
	}
	restored := []SmartQoSConfig{}
	for _, p := range rows {
		if !p.Enabled {
			continue
		}
		if err := s.configureSmartQoS(p, p, true); err != nil {
			s.setSmartProfileError(p.ProfileID, err.Error())
			log.Printf("QoS profile %d restore: %v", p.ProfileID, err)
		} else {
			restored = append(restored, p)
		}
	}
	compiled, contexts, err := s.compileSmartRows(restored)
	if err == nil {
		var exists bool
		exists, err = s.smartTableExists()
		if err == nil {
			rules := smartMultiNFT(compiled, contexts, exists)
			if rules != "" {
				_, err = s.Engine.Run(Command{Args: []string{"nft", "-f", "-"}, Input: rules})
			}
		}
	}
	if err != nil {
		s.SmartQoSError = err.Error()
		log.Printf("QoS classifier restore: %v", err)
	}
}
func (s *Server) smartQoSAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == "/api/qos/rules" && r.Method == "POST" {
		fail(w, 410, errors.New("Use demand-based QoS settings; the previous rule engine was replaced"))
		return true
	}
	if r.URL.Path != "/api/qos/smart" {
		return false
	}
	if r.Method != "GET" && r.Method != "POST" {
		fail(w, 405, errors.New("use GET or POST"))
		return true
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	profileID, err := smartQueryProfile(r)
	if err != nil {
		fail(w, 400, err)
		return true
	}
	p, raw, err := s.loadSmartProfile(profileID)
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
		var body struct {
			Revision string         `json:"revision"`
			Config   SmartQoSConfig `json:"config"`
		}
		if err = decode(w, r, &body); err != nil {
			fail(w, 400, err)
			return true
		}
		if body.Revision != settingsRevision(raw) {
			fail(w, 409, errors.New("QoS settings changed; reload before saving"))
			return true
		}
		if body.Config.ProfileID != profileID {
			fail(w, 400, errors.New("profile ID cannot change"))
			return true
		}
		if err = validateSmartQoS(body.Config); err != nil {
			fail(w, 400, err)
			return true
		}
		err = s.configureSmartQoS(body.Config, p)
		configured := err == nil
		if err == nil {
			err = s.saveSmartProfile(body.Config)
		}
		if err != nil {
			if configured {
				cleanup := body.Config
				cleanup.Enabled = false
				if undo := s.configureSmartQoS(cleanup, body.Config); undo != nil {
					s.setSmartProfileError(profileID, "QoS rollback cleanup: "+undo.Error())
				}
			}
			if p.Enabled {
				if undo := s.configureSmartQoS(p, p); undo != nil {
					s.setSmartProfileError(profileID, "QoS rollback: "+undo.Error())
				}
			}
			fail(w, 400, err)
			return true
		}
		s.setSmartProfileError(profileID, "")
		p, raw, err = s.loadSmartProfile(profileID)
		if err != nil {
			fail(w, 503, err)
			return true
		}
	}
	stats := ""
	if !s.Demo && p.Enabled {
		stats, _ = s.Engine.Run(cmd("tc", "-s", "qdisc", "show", "dev", p.Client))
	}
	reply(w, map[string]any{"config": p, "trafficRevision": smartTrafficRevision(p), "revision": settingsRevision(raw), "runtimeError": s.smartProfileError(profileID), "queueStats": stats, "readOnly": s.Demo})
	return true
}

func smartFilterPrefs(text string) map[int]bool {
	out := map[int]bool{}
	fields := strings.Fields(text)
	for i, v := range fields {
		if v == "pref" && i+1 < len(fields) {
			n, e := strconv.Atoi(fields[i+1])
			if e == nil {
				out[n] = true
			}
		}
	}
	return out
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const smartProfileLimit = 16

func smartProfileClass(p SmartQoSConfig) string { return fmt.Sprintf("7100:%x", 0x1801+p.ProfileID) }
func smartProfileMajor(p SmartQoSConfig) int    { return 0x7801 + p.ProfileID*16 }
func smartProfilePref(p SmartQoSConfig) int     { return 58001 + p.ProfileID*2 }
func smartProfileChain(p SmartQoSConfig) string {
	if p.ProfileID == 0 {
		return "classify"
	}
	return fmt.Sprintf("classify_%d", p.ProfileID)
}
func smartNormalPriority(p SmartQoSConfig) int {
	if p.NormalPriority == nil {
		return 7
	}
	return *p.NormalPriority
}
func smartProfileName(p SmartQoSConfig) string {
	if p.Name != "" {
		return p.Name
	}
	if p.ProfileID == 0 {
		return "OGERO"
	}
	return fmt.Sprintf("QoS %d", p.ProfileID)
}
func smartRuleOrder(p SmartQoSConfig) []int {
	indices := make([]int, len(p.Rules))
	for i := range indices {
		indices[i] = i
	}
	if !p.RuleOrderByPosition {
		sort.SliceStable(indices, func(i, j int) bool { return p.Rules[indices[i]].Priority < p.Rules[indices[j]].Priority })
	}
	return indices
}
func (s *Server) loadExtraSmartProfiles() ([]SmartQoSConfig, []byte, error) {
	raw, err := os.ReadFile(filepath.Join(s.Engine.Dir, "qos-smart-profiles.json"))
	if os.IsNotExist(err) {
		return []SmartQoSConfig{}, []byte("[]"), nil
	}
	if err != nil {
		return nil, nil, err
	}
	var rows []SmartQoSConfig
	if json.Unmarshal(raw, &rows) != nil || len(rows) > smartProfileLimit {
		return nil, nil, errors.New("QoS profiles are unreadable; file preserved")
	}
	seen := map[int]bool{}
	for _, p := range rows {
		if p.ProfileID < 1 || p.ProfileID > smartProfileLimit || seen[p.ProfileID] {
			return nil, nil, errors.New("invalid or duplicate QoS profile ID")
		}
		seen[p.ProfileID] = true
		if err := validateSmartQoS(p); err != nil {
			return nil, nil, err
		}
	}
	return rows, raw, nil
}
func (s *Server) loadSmartProfile(id int) (SmartQoSConfig, []byte, error) {
	if id == 0 {
		return s.loadSmartQoS()
	}
	rows, _, err := s.loadExtraSmartProfiles()
	if err != nil {
		return SmartQoSConfig{}, nil, err
	}
	for _, p := range rows {
		if p.ProfileID == id {
			raw, _ := json.Marshal(p)
			return p, raw, nil
		}
	}
	return SmartQoSConfig{}, nil, errors.New("QoS profile no longer exists")
}
func (s *Server) saveSmartProfile(p SmartQoSConfig) error {
	if p.ProfileID == 0 {
		return saveTelemetryJSON(filepath.Join(s.Engine.Dir, "qos-smart.json"), p)
	}
	rows, _, err := s.loadExtraSmartProfiles()
	if err != nil {
		return err
	}
	for i := range rows {
		if rows[i].ProfileID == p.ProfileID {
			rows[i] = p
			return saveTelemetryJSON(filepath.Join(s.Engine.Dir, "qos-smart-profiles.json"), rows)
		}
	}
	return errors.New("QoS profile no longer exists")
}
func (s *Server) allSmartProfiles() ([]SmartQoSConfig, error) {
	p, _, err := s.loadSmartQoS()
	if err != nil {
		return nil, err
	}
	rows, _, err := s.loadExtraSmartProfiles()
	return append([]SmartQoSConfig{p}, rows...), err
}
func smartQueryProfile(r *http.Request) (int, error) {
	text := r.URL.Query().Get("profile")
	if text == "" {
		return 0, nil
	}
	id, err := strconv.Atoi(text)
	if err != nil || id < 0 || id > smartProfileLimit {
		return 0, errors.New("select a valid QoS profile")
	}
	return id, nil
}
func smartClassifyRules(p SmartQoSConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, " chain %s {\n", smartProfileChain(p))
	for _, i := range smartRuleOrder(p) {
		r := p.Rules[i]
		if !r.Disabled {
			fmt.Fprintf(&b, " %s counter meta priority set 0x%04x%04x return comment %q;\n", qosTrafficReplyMatch(r), smartProfileMajor(p), r.Priority+1, r.Name)
		}
	}
	fmt.Fprintf(&b, " counter meta priority set 0x%04x%04x return comment \"Other OGERO downloads\";\n }\n", smartProfileMajor(p), smartNormalPriority(p)+1)
	return b.String()
}

// Build one atomic classifier for all enabled profiles. The shared WireOS map
// records the latest provider for each TCP reply tuple, rather than allowing a
// stale tuple to match two provider budgets after a path change.
func smartMultiNFT(rows []SmartQoSConfig, contexts map[string]string, exists bool) string {
	enabled := []SmartQoSConfig{}
	for _, p := range rows {
		if p.Enabled {
			enabled = append(enabled, p)
		}
	}
	if len(enabled) == 1 && enabled[0].ProfileID == 0 {
		return smartNFT(enabled[0], contexts[enabled[0].Provider], exists)
	}
	var b strings.Builder
	if exists {
		fmt.Fprintf(&b, "delete table inet %s\n", smartTable)
	}
	if len(enabled) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n comment %q\n", smartTable, smartOwner)
	providerIDs := map[string]int{}
	trackOptimizer := false
	for _, p := range enabled {
		trackOptimizer = trackOptimizer || len(p.WireOSReturns) > 0
	}
	if trackOptimizer {
		fmt.Fprintf(&b, " map wireos_profiles { type ipv4_addr . inet_service . ipv4_addr . inet_service : classid; flags dynamic,timeout; timeout 120s; gc-interval 30s; size 262144; }\n chain remember { type filter hook prerouting priority -97; policy accept;\n")
		for _, p := range enabled {
			if providerIDs[p.Provider] > 0 {
				continue
			}
			providerIDs[p.Provider] = len(providerIDs) + 1
			fmt.Fprintf(&b, " iifname %q meta nfproto ipv4 meta mark 0x50425201 meta l4proto tcp meta priority set ip saddr . tcp sport . ip daddr . tcp dport map @wireos_profiles meta priority != 0x%08x delete @wireos_profiles { ip saddr . tcp sport . ip daddr . tcp dport : 0x00000000 };\n", p.Provider, providerIDs[p.Provider])
			fmt.Fprintf(&b, " iifname %q meta nfproto ipv4 meta mark 0x50425201 meta l4proto tcp update @wireos_profiles { ip saddr . tcp sport . ip daddr . tcp dport timeout 120s : 0x%08x } meta priority set 0 counter;\n", p.Provider, providerIDs[p.Provider])
		}
		b.WriteString(" }\n")
	}
	for _, p := range enabled {
		b.WriteString(smartClassifyRules(p))
	}
	b.WriteString(" chain download { type filter hook forward priority 298; policy accept; meta nfproto != ipv4 return;\n")
	for _, p := range enabled {
		fmt.Fprintf(&b, " oifname %q iifname %s goto %s;\n", p.Client, qosProviderSelector(p.Provider, contexts[p.Provider]), smartProfileChain(p))
		if len(p.WireOSReturns) > 0 {
			names := []string{}
			for _, n := range p.WireOSReturns {
				names = append(names, fmt.Sprintf("%q", n))
			}
			fmt.Fprintf(&b, " oifname %q iifname { %s } meta l4proto tcp meta priority set ip saddr . tcp sport . ip daddr . tcp dport map @wireos_profiles meta priority 0x%08x goto %s;\n", p.Client, strings.Join(names, ", "), providerIDs[p.Provider], smartProfileChain(p))
		}
	}
	b.WriteString(" }\n}\n")
	return b.String()
}
func (s *Server) compiledSmartProfiles(target *SmartQoSConfig) ([]SmartQoSConfig, map[string]string, error) {
	rows, err := s.allSmartProfiles()
	if err != nil {
		return nil, nil, err
	}
	if target != nil {
		found := false
		for i := range rows {
			if rows[i].ProfileID == target.ProfileID {
				rows[i] = *target
				found = true
			}
		}
		if !found {
			rows = append(rows, *target)
		}
	}
	return s.compileSmartRows(rows)
}
func (s *Server) compileSmartRows(rows []SmartQoSConfig) ([]SmartQoSConfig, map[string]string, error) {
	providers := []string{}
	for _, p := range rows {
		if p.Enabled {
			providers = append(providers, p.Provider)
		}
	}
	contexts, err := s.qosProviderContexts(providers)
	if err != nil {
		return nil, nil, err
	}
	compiled := []SmartQoSConfig{}
	for _, p := range rows {
		if !p.Enabled {
			continue
		}
		resolved, err := resolveQoSPriority(QoSProfile{PriorityRules: p.Rules}, s.Engine.Current)
		if err != nil {
			return nil, nil, err
		}
		p.Rules = resolved.PriorityRules
		for _, other := range compiled {
			if other.Client == p.Client && (other.Provider == p.Provider || contexts[other.Provider] != "" && contexts[other.Provider] == contexts[p.Provider]) {
				return nil, nil, errors.New("enabled QoS profiles on the same client interface require separate provider routing contexts")
			}
		}
		compiled = append(compiled, p)
	}
	return compiled, contexts, nil
}
func (s *Server) smartProfilesAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/qos/smart/profiles" {
		return false
	}
	if r.Method != "GET" && r.Method != "POST" {
		fail(w, 405, errors.New("use GET or POST"))
		return true
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	extra, raw, err := s.loadExtraSmartProfiles()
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
			Action   string         `json:"action"`
			ID       int            `json:"id"`
			Config   SmartQoSConfig `json:"config"`
		}
		if err = decode(w, r, &body); err != nil {
			fail(w, 400, err)
			return true
		}
		if body.Revision != settingsRevision(raw) {
			fail(w, 409, errors.New("QoS profiles changed; reload before saving"))
			return true
		}
		switch body.Action {
		case "add":
			used := map[int]bool{}
			for _, p := range extra {
				used[p.ProfileID] = true
			}
			id := 0
			for i := 1; i <= smartProfileLimit; i++ {
				if !used[i] {
					id = i
					break
				}
			}
			if id == 0 {
				fail(w, 400, errors.New("at most 16 additional QoS profiles"))
				return true
			}
			p := body.Config
			p.ProfileID = id
			p.Enabled = false
			if err = validateSmartQoS(p); err != nil {
				fail(w, 400, err)
				return true
			}
			extra = append(extra, p)
			err = saveTelemetryJSON(filepath.Join(s.Engine.Dir, "qos-smart-profiles.json"), extra)
		case "remove":
			index := -1
			for i, p := range extra {
				if p.ProfileID == body.ID {
					index = i
				}
			}
			if index < 0 {
				fail(w, 400, errors.New("select an additional profile; the default profile can be disabled"))
				return true
			}
			p := extra[index]
			off := p
			off.Enabled = false
			if err = s.configureSmartQoS(off, p); err != nil {
				if p.Enabled {
					if rollback := s.configureSmartQoS(p, p); rollback != nil {
						s.setSmartProfileError(p.ProfileID, "Remove rollback: "+rollback.Error())
					}
				}
				fail(w, 400, err)
				return true
			}
			next := append([]SmartQoSConfig{}, extra[:index]...)
			next = append(next, extra[index+1:]...)
			err = saveTelemetryJSON(filepath.Join(s.Engine.Dir, "qos-smart-profiles.json"), next)
			if err != nil && p.Enabled {
				_ = s.configureSmartQoS(p, p)
			}
		default:
			err = errors.New("choose add or remove")
		}
		if err != nil {
			fail(w, 400, err)
			return true
		}
		extra, raw, err = s.loadExtraSmartProfiles()
		if err != nil {
			fail(w, 503, err)
			return true
		}
	}
	p, _, err := s.loadSmartQoS()
	if err != nil {
		fail(w, 503, err)
		return true
	}
	reply(w, map[string]any{"profiles": append([]SmartQoSConfig{p}, extra...), "revision": settingsRevision(raw), "readOnly": s.Demo})
	return true
}

type smartProfileMonitors struct {
	mu        sync.Mutex
	Histories map[int]*smartQoSHistory
}

func (s *Server) extraSmartHistory(id int) *smartQoSHistory {
	s.SmartProfiles.mu.Lock()
	defer s.SmartProfiles.mu.Unlock()
	h := s.SmartProfiles.Histories[id]
	if h == nil {
		h = newSmartQoSHistory(filepath.Join(s.Engine.Dir, fmt.Sprintf("qos-smart-history-%d.json", id)), s.Demo)
		s.attachGraphHistory(h.History, "qos", id)
		s.SmartProfiles.Histories[id] = h
	}
	return h
}
func (s *Server) sampleExtraSmartTraffic(ctx context.Context) {
	if s.SmartProfiles == nil || ctx.Err() != nil {
		return
	}
	rows, _, err := s.loadExtraSmartProfiles()
	if err != nil {
		return
	}
	for _, p := range rows {
		if ctx.Err() != nil {
			return
		}
		s.sampleOneSmartProfile(ctx, p, s.extraSmartHistory(p.ProfileID))
	}
}
func (s *Server) closeExtraSmartHistory() {
	if s.SmartProfiles == nil {
		return
	}
	s.SmartProfiles.mu.Lock()
	defer s.SmartProfiles.mu.Unlock()
	for _, h := range s.SmartProfiles.Histories {
		h.close()
	}
}

func (s *Server) setSmartProfileError(id int, message string) {
	if id == 0 {
		s.SmartQoSError = message
		return
	}
	if s.SmartProfileErrors == nil {
		s.SmartProfileErrors = map[int]string{}
	}
	s.SmartProfileErrors[id] = message
}
func (s *Server) smartProfileError(id int) string {
	if id == 0 {
		return s.SmartQoSError
	}
	return s.SmartProfileErrors[id]
}

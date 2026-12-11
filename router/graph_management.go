package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type graphRef struct {
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	ProfileID int    `json:"profileId,omitempty"`
	Name      string `json:"name"`
}

func (g graphRef) key() string { return g.Kind + "/" + strconv.Itoa(g.ProfileID) + "/" + g.ID }

type graphPreferences struct {
	Version int                 `json:"version"`
	Order   string              `json:"order"`
	Removed map[string]graphRef `json:"removed"`
	Started map[string]int64    `json:"started"`
}
type graphRegistry struct {
	mu       sync.Mutex
	Path     string
	ReadOnly bool
	Error    atomic.Value
	value    atomic.Value
}
type graphEntry struct {
	graphRef
	Removed   bool `json:"removed"`
	Available bool `json:"available"`
	Disabled  bool `json:"disabled"`
	History   bool `json:"history"`
}

func validGraphRef(g graphRef) bool {
	if g.ProfileID < 0 || g.ProfileID > smartProfileLimit || len(g.Name) > 512 {
		return false
	}
	switch g.Kind {
	case "interfaces":
		return g.ProfileID == 0 && ifacePattern.MatchString(g.ID)
	case "resources":
		for _, d := range resourceDescriptions {
			if g.ID == d.Key && g.ProfileID == 0 {
				return true
			}
		}
	case "qos":
		return ifacePattern.MatchString(g.ID)
	case "source-nat", "destination-nat":
		return g.ProfileID == 0 && ifacePattern.MatchString(g.ID)
	}
	return false
}
func newGraphRegistry(path string, ro bool) *graphRegistry {
	r := &graphRegistry{Path: path, ReadOnly: ro}
	v := graphPreferences{Version: 1, Order: "asc", Removed: map[string]graphRef{}, Started: map[string]int64{}}
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, &v)
		if err == nil && (v.Version != 1 || (v.Order != "asc" && v.Order != "desc") || len(v.Removed) > 1024 || len(v.Started) > 2048) {
			err = errors.New("invalid graph preferences")
		}
		if err == nil {
			for key, g := range v.Removed {
				if !validGraphRef(g) || key != g.key() {
					err = errors.New("invalid removed graph")
				}
			}
		}
	}
	if err != nil && !os.IsNotExist(err) {
		r.Error.Store("Graph settings could not be loaded; collection paused and existing history preserved.")
		v = graphPreferences{Version: 1, Order: "asc"}
	}
	if v.Removed == nil {
		v.Removed = map[string]graphRef{}
	}
	if v.Started == nil {
		v.Started = map[string]int64{}
	}
	r.value.Store(v)
	return r
}
func (r *graphRegistry) error() string {
	v := r.Error.Load()
	if v == nil {
		return ""
	}
	return v.(string)
}
func (r *graphRegistry) snapshot() graphPreferences { return r.value.Load().(graphPreferences) }
func (r *graphRegistry) allowed(kind string, profile int, id string) bool {
	if r == nil {
		return true
	}
	if r.error() != "" {
		return false
	}
	_, blocked := r.snapshot().Removed[(graphRef{Kind: kind, ProfileID: profile, ID: id}).key()]
	return !blocked
}
func (r *graphRegistry) started(kind string, profile int, id string) int64 {
	if r == nil {
		return 0
	}
	return r.snapshot().Started[(graphRef{Kind: kind, ProfileID: profile, ID: id}).key()]
}
func cloneGraphPreferences(v graphPreferences) graphPreferences {
	b, _ := json.Marshal(v)
	var out graphPreferences
	_ = json.Unmarshal(b, &out)
	return out
}
func graphRevision(v graphPreferences) string { b, _ := json.Marshal(v); return settingsRevision(b) }
func (h *trafficHistory) purgeGraph(id string) error {
	if h == nil {
		return errors.New("history monitor is starting")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ReadOnly || h.loadFailed {
		return errors.New("history is read-only or unreadable; existing file preserved")
	}
	next := h.Data
	next.Interfaces = map[string]*trafficInterface{}
	for name, v := range h.Data.Interfaces {
		if name != id {
			next.Interfaces[name] = v
		}
	}
	if _, ok := h.Data.Interfaces[id]; ok {
		if err := saveTelemetryJSON(h.Path, next); err != nil {
			return errors.New("could not delete saved graph history")
		}
	}
	h.Data = next
	h.StorageError = ""
	previous := []InterfaceMetric{}
	for _, v := range h.Previous.Interfaces {
		if v.Name != id {
			previous = append(previous, v)
		}
	}
	h.Previous.Interfaces = previous
	return nil
}
func resourceFields(id string) []int {
	for _, d := range resourceDescriptions {
		if d.Key == id {
			out := append([]int{}, d.Fields...)
			if d.Capacity >= 0 {
				out = append(out, d.Capacity)
			}
			return out
		}
	}
	return nil
}
func (h *resourceHistory) purgeGraph(id string) error {
	if h == nil {
		return errors.New("resource history is starting")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ReadOnly || h.loadFailed {
		return errors.New("resource history is read-only or unreadable")
	}
	raw, _ := json.Marshal(h.Data)
	var next resourceDisk
	_ = json.Unmarshal(raw, &next)
	fields := resourceFields(id)
	for key, rows := range next.Periods {
		keep := []resourceBucket{}
		for _, b := range rows {
			for _, i := range fields {
				b.Seconds[i] = 0
				b.Totals[i] = 0
			}
			observed := false
			for _, v := range b.Seconds {
				observed = observed || v > 0
			}
			if observed {
				keep = append(keep, b)
			}
		}
		next.Periods[key] = keep
	}
	if err := saveTelemetryJSON(h.Path, next); err != nil {
		return errors.New("could not delete resource graph history")
	}
	h.Data = next
	h.StorageError = ""
	for _, i := range fields {
		h.Previous.Values[i] = nil
		h.GraphReset[i] = true
	}
	return nil
}
func (s *Server) attachGraphHistory(h *trafficHistory, kind string, profile int) {
	if h == nil || s.Graphs == nil {
		return
	}
	h.GraphAllowed = func(id string) bool { return s.Graphs.allowed(kind, profile, id) }
	if !h.ReadOnly {
		for _, g := range s.Graphs.snapshot().Removed {
			if g.Kind == kind && g.ProfileID == profile {
				if err := h.purgeGraph(g.ID); err != nil {
					h.mu.Lock()
					h.StorageError = "Removed graph history could not be deleted; its collection remains stopped."
					h.mu.Unlock()
				}
			}
		}
	}
}
func (s *Server) attachResourceGraphs() {
	h := s.ResourceHistory
	if h == nil || s.Graphs == nil {
		return
	}
	h.GraphAllowed = func(id string) bool { return s.Graphs.allowed("resources", 0, id) }
	h.GraphStarted = func(id string) int64 { return s.Graphs.started("resources", 0, id) }
	if !h.ReadOnly {
		for _, g := range s.Graphs.snapshot().Removed {
			if g.Kind == "resources" {
				if err := h.purgeGraph(g.ID); err != nil {
					h.mu.Lock()
					h.StorageError = "Removed resource history could not be deleted; its collection remains stopped."
					h.mu.Unlock()
				}
			}
		}
	}
}

// Caller holds Engine.mu, matching collector lock order. No native network calls.
func (s *Server) graphInventory() []graphEntry {
	rows := map[string]graphEntry{}
	add := func(g graphRef, disabled bool, history bool) {
		v := graphEntry{graphRef: g, Available: true, Disabled: disabled, History: history}
		if old, ok := rows[g.key()]; ok {
			v.History = v.History || old.History
			v.Disabled = v.Disabled || old.Disabled
			if g.Name == g.ID {
				v.Name = old.Name
			}
		}
		rows[g.key()] = v
	}
	s.mu.RLock()
	metrics := s.Metrics
	links := append([]byte{}, s.Snapshot["links"]...)
	s.mu.RUnlock()
	var ll []struct {
		Ifname string   `json:"ifname"`
		Alias  string   `json:"ifalias"`
		Flags  []string `json:"flags"`
	}
	_ = json.Unmarshal(links, &ll)
	for _, l := range ll {
		name := l.Alias
		if name == "" {
			name = l.Ifname
		}
		disabled := len(l.Flags) > 0 && !strings.Contains(" "+strings.Join(l.Flags, " ")+" ", " UP ")
		add(graphRef{Kind: "interfaces", ID: l.Ifname, Name: name}, disabled, false)
	}
	for _, m := range metrics.Interfaces {
		add(graphRef{Kind: "interfaces", ID: m.Name, Name: m.Name}, false, false)
	}
	for _, v := range s.Engine.Current.VLANs {
		name := v.Label
		if name == "" {
			name = v.Name
		}
		add(graphRef{Kind: "interfaces", ID: v.Name, Name: name}, v.Disabled, false)
	}
	if s.TrafficHistory != nil {
		s.TrafficHistory.mu.Lock()
		for id := range s.TrafficHistory.Data.Interfaces {
			add(graphRef{Kind: "interfaces", ID: id, Name: id}, false, true)
		}
		s.TrafficHistory.mu.Unlock()
	}
	for _, d := range resourceDescriptions {
		add(graphRef{Kind: "resources", ID: d.Key, Name: d.Label}, false, true)
	}
	profiles := []SmartQoSConfig{}
	if p, _, err := s.loadSmartQoS(); err == nil {
		profiles = append(profiles, p)
	}
	if extra, _, err := s.loadExtraSmartProfiles(); err == nil {
		profiles = append(profiles, extra...)
	}
	for _, p := range profiles {
		prefix := smartProfileName(p) + " · "
		for _, r := range p.Rules {
			add(graphRef{Kind: "qos", ProfileID: p.ProfileID, ID: smartSeriesID(p, &r), Name: prefix + r.Name}, !p.Enabled || r.Disabled, false)
		}
		add(graphRef{Kind: "qos", ProfileID: p.ProfileID, ID: smartSeriesID(p, nil), Name: prefix + "Other traffic"}, !p.Enabled, false)
	}
	for _, r := range s.Engine.Current.SourceNATRules {
		add(graphRef{Kind: "source-nat", ID: sourceNATSeriesID(r), Name: r.Name}, r.Disabled, false)
	}
	add(graphRef{Kind: "source-nat", ID: "unassigned", Name: "Unassigned older/foreign Source NAT connections"}, false, false)
	for _, r := range s.Engine.Current.DestinationNATRules {
		add(graphRef{Kind: "destination-nat", ID: destinationNATSeriesID(r), Name: r.Name}, r.Disabled, false)
	}
	add(graphRef{Kind: "destination-nat", ID: "unassigned", Name: "Unassigned older/changed connections"}, false, false)
	prefs := s.Graphs.snapshot()
	for key, g := range prefs.Removed {
		v, ok := rows[key]
		if !ok {
			v = graphEntry{graphRef: g}
		}
		v.Removed = true
		rows[key] = v
	}
	out := []graphEntry{}
	for _, v := range rows {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a == b {
			return out[i].key() < out[j].key()
		}
		if prefs.Order == "desc" {
			return a > b
		}
		return a < b
	})
	return out
}
func (s *Server) purgeManagedGraph(g graphRef) error {
	switch g.Kind {
	case "interfaces":
		return s.TrafficHistory.purgeGraph(g.ID)
	case "resources":
		return s.ResourceHistory.purgeGraph(g.ID)
	case "qos":
		h := s.SmartQoSHistory
		if g.ProfileID > 0 {
			if s.SmartProfiles == nil {
				return errors.New("QoS histories are starting")
			}
			h = s.extraSmartHistory(g.ProfileID)
		}
		if h == nil {
			return errors.New("QoS monitor is starting")
		}
		return h.History.purgeGraph(g.ID)
	case "source-nat":
		if s.SourceTraffic == nil {
			return errors.New("Source NAT monitor is starting")
		}
		return s.SourceTraffic.History.purgeGraph(g.ID)
	case "destination-nat":
		if s.DestinationTraffic == nil {
			return errors.New("Destination NAT monitor is starting")
		}
		return s.DestinationTraffic.History.purgeGraph(g.ID)
	}
	return errors.New("unknown graph category")
}
func (s *Server) graphsAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/graphs" {
		return false
	}
	if s.Graphs == nil {
		fail(w, 503, errors.New("Graph settings are starting"))
		return true
	}
	if r.Method != "GET" && r.Method != "POST" {
		fail(w, 405, errors.New("use GET or POST"))
		return true
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	registry := s.Graphs
	registry.mu.Lock()
	defer registry.mu.Unlock()
	prefs := registry.snapshot()
	if r.Method == "POST" {
		if s.Demo || registry.ReadOnly || registry.error() != "" {
			fail(w, 403, errors.New("Graph settings are read-only or unreadable"))
			return true
		}
		var body struct {
			Action string `json:"action"`
			graphRef
			Revision      string `json:"revision"`
			Order         string `json:"order"`
			DeleteHistory bool   `json:"deleteHistory"`
		}
		if err := decode(w, r, &body); err != nil {
			fail(w, 400, err)
			return true
		}
		if body.Revision != graphRevision(prefs) {
			fail(w, 409, errors.New("Graphs changed; refresh the list before editing"))
			return true
		}
		next := cloneGraphPreferences(prefs)
		if body.Action == "sort" {
			if body.Order != "asc" && body.Order != "desc" {
				fail(w, 400, errors.New("choose ascending or descending"))
				return true
			}
			next.Order = body.Order
		} else {
			var entry *graphEntry
			for _, v := range s.graphInventory() {
				if v.key() == body.graphRef.key() {
					copy := v
					entry = &copy
					break
				}
			}
			if entry == nil || !validGraphRef(entry.graphRef) {
				fail(w, 400, errors.New("select an available graph"))
				return true
			}
			g := entry.graphRef
			switch body.Action {
			case "remove":
				if !body.DeleteHistory {
					fail(w, 400, errors.New("confirm removal and saved-history deletion"))
					return true
				}
				if len(next.Removed) >= 1024 && !entry.Removed {
					fail(w, 400, errors.New("graph removal list is full"))
					return true
				}
				next.Removed[g.key()] = g
				delete(next.Started, g.key())
			case "add":
				if !entry.Available || !entry.Removed {
					fail(w, 400, errors.New("select an available removed graph"))
					return true
				}
				delete(next.Removed, g.key())
				next.Started[g.key()] = time.Now().Unix()
			default:
				fail(w, 400, errors.New("choose add, remove or sort"))
				return true
			}
			// Durable tombstone first: startup completes deletion after a crash, and
			// collection cannot recreate a removed graph between disk operations.
			if body.Action == "remove" {
				if err := saveTelemetryJSON(registry.Path, next); err != nil {
					fail(w, 500, errors.New("could not save graph settings"))
					return true
				}
				registry.value.Store(next)
			}
			if err := s.purgeManagedGraph(g); err != nil {
				if body.Action == "remove" {
					if rollback := saveTelemetryJSON(registry.Path, prefs); rollback == nil {
						registry.value.Store(prefs)
					}
				}
				fail(w, 500, err)
				return true
			}
		}
		if err := saveTelemetryJSON(registry.Path, next); err != nil {
			fail(w, 500, errors.New("could not save graph settings"))
			return true
		}
		registry.value.Store(next)
		prefs = next
	}
	reply(w, map[string]any{"graphs": s.graphInventory(), "order": prefs.Order, "revision": graphRevision(prefs), "storageError": registry.error(), "readOnly": s.Demo || registry.ReadOnly || registry.error() != ""})
	return true
}

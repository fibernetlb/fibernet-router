package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"
)

type smartCounter struct {
	Bytes      uint64 `json:"bytes"`
	Packets    uint64 `json:"packets"`
	Generation int    `json:"-"`
}
type smartTrafficRow struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Index            int     `json:"index"`
	Disabled         bool    `json:"disabled"`
	Active           bool    `json:"active"`
	Ready            bool    `json:"ready"`
	DownloadMbps     float64 `json:"downloadMbps"`
	PacketsPerSecond float64 `json:"packetsPerSecond"`
	Bytes            uint64  `json:"bytes"`
	Packets          uint64  `json:"packets"`
}
type smartQoSHistory struct {
	mu       sync.Mutex
	History  *trafficHistory
	At       time.Time
	Previous map[string]smartCounter
	Rows     []smartTrafficRow
	Revision string
	Normal   smartTrafficRow
	Error    string
	Cancel   context.CancelFunc
	Done     chan struct{}
	Once     sync.Once
}

func newSmartQoSHistory(path string, readOnly bool) *smartQoSHistory {
	return &smartQoSHistory{History: newTrafficHistory(path, readOnly), Previous: map[string]smartCounter{}, Rows: []smartTrafficRow{}}
}
func smartSeriesID(p SmartQoSConfig, r *QoSPriorityRule) string {
	var match any = "normal"
	if r != nil {
		raw, _ := json.Marshal(r)
		var m map[string]any
		json.Unmarshal(raw, &m)
		for _, key := range []string{"disabled", "comment", "prefixComments", "sourceASNPrefixes", "destinationASNPrefixes", "sourceASNResolvedAt", "destinationASNResolvedAt", "priority"} {
			delete(m, key)
		}
		match = m
	}
	raw, _ := json.Marshal([]any{p.Provider, p.Client, match})
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("q%x", sum[:7])
}
func (h *smartQoSHistory) record(at time.Time, p, compiled SmartQoSConfig, counters []smartCounter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	dt := at.Sub(h.At).Seconds()
	rows := []smartTrafficRow{}
	observations := []InterfaceMetric{}
	previous := map[string]smartCounter{}
	position := 0
	add := func(id, name string, index int, disabled, active bool, c smartCounter) smartTrafficRow {
		row := smartTrafficRow{ID: id, Name: name, Index: index, Disabled: disabled, Active: active, Bytes: c.Bytes, Packets: c.Packets}
		old, ok := h.Previous[id]
		if !active {
			row.Ready = true
		} else if ok && dt > 0 && dt <= 30 && c.Generation == old.Generation && c.Bytes >= old.Bytes && c.Packets >= old.Packets {
			row.Ready = true
			row.DownloadMbps = float64(c.Bytes-old.Bytes) * 8 / dt / 1e6
			row.PacketsPerSecond = float64(c.Packets-old.Packets) / dt
		}
		previous[id] = c
		observations = append(observations, InterfaceMetric{Name: id, Index: c.Generation, RxBytes: c.Bytes})
		return row
	}
	// Exact duplicate matches still have separate counters (later duplicates get
	// zero under first-match classification), so keep separate stable series.
	seen := map[string]int{}
	for i, r := range p.Rules {
		id := smartSeriesID(p, &r)
		seen[id]++
		if seen[id] > 1 {
			sum := sha256.Sum256([]byte(fmt.Sprint(id, "/", seen[id])))
			id = fmt.Sprintf("q%x", sum[:7])
		}
		active := p.Enabled && !compiled.Rules[i].Disabled
		c := smartCounter{Generation: -1}
		if active {
			c = counters[position]
			position++
		}
		rows = append(rows, add(id, r.Name, i, r.Disabled, active, c))
	}
	normal := smartCounter{Generation: -1}
	if p.Enabled {
		normal = counters[position]
	}
	h.Normal = add(smartSeriesID(p, nil), "Other traffic", -1, !p.Enabled, p.Enabled, normal)
	h.History.mu.Lock()
	liveIDs := map[string]bool{}
	for _, v := range observations {
		liveIDs[v.Name] = true
	}
	if len(h.History.Data.Interfaces)+len(observations) > 80 {
		candidates := []string{}
		for id := range h.History.Data.Interfaces {
			if !liveIDs[id] {
				candidates = append(candidates, id)
			}
		}
		sort.Slice(candidates, func(i, j int) bool {
			return h.History.Data.Interfaces[candidates[i]].LastSeen < h.History.Data.Interfaces[candidates[j]].LastSeen
		})
		for _, id := range candidates {
			if len(h.History.Data.Interfaces)+len(observations) <= 80 {
				break
			}
			delete(h.History.Data.Interfaces, id)
		}
	}
	h.History.mu.Unlock()
	h.History.record(Metrics{At: at, Interfaces: observations})
	h.At = at
	h.Previous = previous
	h.Rows = rows
	h.Revision = smartTrafficRevision(p)
	h.Error = ""
}

// Join the mutex wait queue instead of repeatedly losing synchronized ticks.
// A single waiting worker per collector releases the lock if shutdown wins.
// Readers retain their own bounded I/O context after acquiring the snapshot lock.
func lockTelemetry(ctx context.Context, mu *sync.Mutex) bool {
	if ctx.Err() != nil {
		return false
	}
	if mu.TryLock() {
		return true
	}
	acquired := make(chan struct{})
	go func() {
		mu.Lock()
		select {
		case acquired <- struct{}{}:
		case <-ctx.Done():
			mu.Unlock()
		}
	}()
	select {
	case <-acquired:
		return true
	case <-ctx.Done():
		return false
	}
}
func (s *Server) lockSmartTraffic(ctx context.Context) bool { return lockTelemetry(ctx, &s.Engine.mu) }
func (s *Server) sampleSmartTraffic(ctx context.Context) {
	h := s.SmartQoSHistory
	if h == nil {
		return
	}
	if !s.lockSmartTraffic(ctx) {
		if ctx.Err() == nil {
			h.mu.Lock()
			h.Error = "QoS traffic sampling postponed while network settings are changing"
			h.mu.Unlock()
		}
		return
	}
	defer s.Engine.mu.Unlock()
	batch, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	p, _, err := s.loadSmartQoS()
	if err == nil {
		s.sampleOneSmartProfile(batch, p, h)
	} else {
		h.mu.Lock()
		h.Error = err.Error()
		h.mu.Unlock()
	}
	s.sampleExtraSmartTraffic(batch)
}
func (s *Server) sampleOneSmartProfile(ctx context.Context, p SmartQoSConfig, h *smartQoSHistory) {
	compiled := p
	var counters []smartCounter
	var err error
	if p.Enabled {
		resolved, e := resolveQoSPriority(QoSProfile{PriorityRules: p.Rules}, s.Engine.Current)
		err = e
		compiled.Rules = resolved.PriorityRules
		if err == nil {
			counters, err = readSmartNFTCounters(ctx, compiled)
		}
	}
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			h.mu.Lock()
			h.Error = "QoS counter sample timed out"
			h.mu.Unlock()
		}
		return
	}
	if err != nil {
		h.mu.Lock()
		h.Error = err.Error()
		h.mu.Unlock()
		return
	}
	h.record(time.Now(), p, compiled, counters)
}
func (s *Server) startSmartTraffic() {
	h := s.SmartQoSHistory
	if h == nil || h.History.ReadOnly {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.Cancel = cancel
	h.Done = make(chan struct{})
	go func() {
		defer close(h.Done)
		s.sampleSmartTraffic(ctx)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.sampleSmartTraffic(ctx)
			}
		}
	}()
}
func (h *smartQoSHistory) close() {
	if h == nil {
		return
	}
	h.Once.Do(func() {
		if h.Cancel != nil {
			h.Cancel()
			<-h.Done
		}
		h.History.flush()
	})
}
func (s *Server) smartTrafficAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/qos/smart/traffic" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	profileID, queryErr := smartQueryProfile(r)
	if queryErr != nil {
		fail(w, 400, queryErr)
		return true
	}
	h := s.SmartQoSHistory
	if profileID > 0 {
		h = nil
		s.Engine.mu.Lock()
		_, _, err := s.loadSmartProfile(profileID)
		if err == nil && s.SmartProfiles != nil {
			h = s.extraSmartHistory(profileID)
		}
		s.Engine.mu.Unlock()
		if err != nil {
			fail(w, 404, err)
			return true
		}
	}
	if h == nil {
		fail(w, 503, errors.New("QoS traffic monitor is starting"))
		return true
	}
	id := r.URL.Query().Get("rule")
	h.mu.Lock()
	rows := append([]smartTrafficRow{}, h.Rows...)
	normal, at, collectionError, revision := h.Normal, h.At, h.Error, h.Revision
	h.mu.Unlock()
	if !at.IsZero() && time.Since(at) > 20*time.Second && collectionError == "" {
		collectionError = "QoS traffic samples are stale"
	}
	valid := id == "" || id == normal.ID
	for _, row := range rows {
		valid = valid || row.ID == id
	}
	if !valid {
		fail(w, 404, errors.New("select a current QoS rule"))
		return true
	}
	history := h.History.view(id, time.Now()).(map[string]any)
	reply(w, map[string]any{"revision": revision, "rules": rows, "normal": normal, "at": smartTrafficUnix(at), "sampleSeconds": 5, "collectionError": collectionError, "storageError": history["storageError"], "graphs": history["graphs"], "firstSeen": history["firstSeen"], "now": history["now"]})
	return true
}

func smartTrafficRevision(p SmartQoSConfig) string {
	raw, _ := json.Marshal(p)
	return settingsRevision(raw)
}
func smartTrafficUnix(at time.Time) int64 {
	if at.IsZero() {
		return 0
	}
	return at.Unix()
}

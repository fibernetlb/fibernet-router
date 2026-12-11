package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const conntrackHistoryLimit = 7*24*60 + 2

type conntrackHealthSample struct {
	At             int64             `json:"at"`
	Count          uint64            `json:"count"`
	Maximum        uint64            `json:"maximum"`
	Buckets        uint64            `json:"buckets"`
	Usage          float64           `json:"usage"`
	Pressure       string            `json:"pressure"`
	NetPerSecond   float64           `json:"netPerSecond"`
	RateReady      bool              `json:"rateReady"`
	Counters       conntrackCounters `json:"counters"`
	CountersReady  bool              `json:"countersReady"`
	DropDelta      uint64            `json:"dropDelta"`
	CounterSeconds float64           `json:"counterSeconds"`
	CounterError   string            `json:"counterError,omitempty"`
}
type conntrackHealthBucket struct {
	At          int64   `json:"at"`
	PeakCount   uint64  `json:"peakCount"`
	PeakPercent float64 `json:"peakPercent"`
	Drops       uint64  `json:"drops"`
	Samples     int     `json:"samples"`
}
type conntrackHealthEvent struct {
	At      int64  `json:"at"`
	Kind    string `json:"kind"`
	Level   string `json:"level"`
	Count   uint64 `json:"count"`
	Maximum uint64 `json:"maximum"`
	Message string `json:"message"`
}
type conntrackHealthDisk struct {
	Version      int                     `json:"version"`
	FirstSeen    int64                   `json:"firstSeen"`
	Boot         string                  `json:"boot"`
	Latest       conntrackHealthSample   `json:"latest"`
	LastCounters conntrackCounters       `json:"lastCounters"`
	CounterAt    int64                   `json:"counterAt"`
	LastDropAt   int64                   `json:"lastDropAt"`
	History      []conntrackHealthBucket `json:"history"`
	Events       []conntrackHealthEvent  `json:"events"`
}
type conntrackHealthSummary struct {
	conntrackHealthSample
	Ready            bool    `json:"ready"`
	RecentDrops      bool    `json:"recentDrops"`
	LastDropAt       int64   `json:"lastDropAt"`
	PeakCount24h     uint64  `json:"peakCount24h"`
	PeakUsage24h     float64 `json:"peakUsage24h"`
	BootMaximum      uint64  `json:"bootMaximum"`
	BootBuckets      uint64  `json:"bootBuckets"`
	SampleSeconds    int     `json:"sampleSeconds"`
	WarningPercent   int     `json:"warningPercent"`
	CriticalPercent  int     `json:"criticalPercent"`
	EmergencyPercent int     `json:"emergencyPercent"`
	CollectionError  string  `json:"collectionError,omitempty"`
	StorageError     string  `json:"storageError,omitempty"`
}
type conntrackHealth struct {
	mu                            sync.Mutex
	Path, Boot                    string
	BootMaximum, BootBuckets      uint64
	ReadOnly, LoadFailed          bool
	Data                          conntrackHealthDisk
	StorageError, CollectionError string
	LastSave, LastDropLog         time.Time
	Cancel                        context.CancelFunc
	Done                          chan struct{}
	CloseOnce                     sync.Once
}

func newConntrackHealth(path string, readOnly bool) *conntrackHealth {
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	h := &conntrackHealth{Path: path, Boot: strings.TrimSpace(string(boot)), ReadOnly: readOnly, Data: conntrackHealthDisk{Version: 1, History: []conntrackHealthBucket{}, Events: []conntrackHealthEvent{}}}
	h.BootMaximum, h.BootBuckets = readConntrackBootTargets()
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return h
	}
	if err == nil {
		defer file.Close()
		var data conntrackHealthDisk
		decoder := json.NewDecoder(io.LimitReader(file, 8<<20))
		err = decoder.Decode(&data)
		if err == nil {
			err = validateConntrackHealth(data)
		}
		if err == nil {
			var extra any
			if decoder.Decode(&extra) != io.EOF {
				err = errors.New("trailing conntrack history data")
			}
		}
		if err == nil {
			h.Data = data
			return h
		}
	}
	h.LoadFailed = true
	h.StorageError = "Connection history could not be loaded; the existing file is preserved."
	return h
}
func validateConntrackHealth(data conntrackHealthDisk) error {
	if data.Version != 1 || data.FirstSeen < 0 || data.Latest.At < 0 || data.FirstSeen > data.Latest.At || len(data.History) > conntrackHistoryLimit || len(data.Events) > 100 {
		return errors.New("invalid conntrack history")
	}
	if data.Latest.At > 0 && (data.Latest.Maximum == 0 || data.Latest.Buckets == 0 || data.Latest.Count > 1<<53 || data.Latest.Maximum > 1<<53) {
		return errors.New("invalid saved connection gauge")
	}
	previous := int64(-1)
	for _, b := range data.History {
		if b.At <= previous || b.At%60 != 0 || b.At > data.Latest.At || b.Samples < 1 || b.Samples > 60 || b.PeakCount > 1<<53 || b.PeakPercent < 0 || math.IsNaN(b.PeakPercent) || math.IsInf(b.PeakPercent, 0) {
			return errors.New("invalid connection history bucket")
		}
		previous = b.At
	}
	return nil
}
func readConntrackGauge() (count, maximum, buckets uint64, err error) {
	values := []*uint64{&count, &maximum, &buckets}
	for i, name := range []string{"nf_conntrack_count", "nf_conntrack_max", "nf_conntrack_buckets"} {
		raw, e := os.ReadFile("/proc/sys/net/netfilter/" + name)
		if e != nil {
			return 0, 0, 0, e
		}
		*values[i], err = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			return 0, 0, 0, err
		}
	}
	if maximum == 0 || buckets == 0 {
		return 0, 0, 0, errors.New("connection tracking is not configured")
	}
	return
}
func conntrackPressure(usage float64, previous string) string {
	if usage >= 90 || previous == "emergency" && usage >= 85 {
		return "emergency"
	}
	if usage >= 75 || previous == "critical" && usage >= 70 {
		return "critical"
	}
	if usage >= 50 || previous == "warning" && usage >= 45 {
		return "warning"
	}
	return "healthy"
}
func (h *conntrackHealth) eventLocked(at time.Time, kind, level, message string) {
	c := h.Data.Latest
	h.Data.Events = append(h.Data.Events, conntrackHealthEvent{At: at.Unix(), Kind: kind, Level: level, Count: c.Count, Maximum: c.Maximum, Message: message})
	if len(h.Data.Events) > 100 {
		h.Data.Events = append([]conntrackHealthEvent{}, h.Data.Events[len(h.Data.Events)-100:]...)
	}
	if !h.ReadOnly {
		log.Printf("Conntrack health: %s %s: %s count=%d maximum=%d", level, kind, message, c.Count, c.Maximum)
	}
}
func (h *conntrackHealth) record(at time.Time, count, maximum, buckets uint64, counters conntrackCounters, counterErr error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if maximum == 0 || buckets == 0 || at.Unix() <= 0 || count > 1<<53 || maximum > 1<<53 {
		return
	}
	old := h.Data.Latest
	if old.At > 0 && at.Unix() <= old.At {
		return
	}
	sample := conntrackHealthSample{At: at.Unix(), Count: count, Maximum: maximum, Buckets: buckets, Usage: float64(count) * 100 / float64(maximum), Counters: counters, CountersReady: counterErr == nil}
	sameBoot := h.Boot != "" && h.Data.Boot == h.Boot
	dt := float64(sample.At - old.At)
	if sameBoot && old.At > 0 && dt > 0 && dt <= 30 {
		sample.NetPerSecond = (float64(count) - float64(old.Count)) / dt
		sample.RateReady = true
	}
	sample.Pressure = conntrackPressure(sample.Usage, old.Pressure)
	if !sameBoot {
		h.Data.CounterAt = 0
		h.Data.LastCounters = conntrackCounters{}
		h.Data.LastDropAt = 0
		sample.Pressure = conntrackPressure(sample.Usage, "")
	}
	if counterErr != nil {
		sample.CounterError = counterErr.Error()
	} else {
		if sameBoot && h.Data.CounterAt > 0 && counters.Drops >= h.Data.LastCounters.Drops {
			sample.DropDelta = counters.Drops - h.Data.LastCounters.Drops
			sample.CounterSeconds = float64(sample.At - h.Data.CounterAt)
		}
		h.Data.LastCounters = counters
		h.Data.CounterAt = sample.At
	}
	h.Data.Latest = sample
	h.Data.Boot = h.Boot
	if h.Data.FirstSeen == 0 {
		h.Data.FirstSeen = sample.At
	}
	changed := false
	if h.CollectionError != "" {
		h.eventLocked(at, "monitor", "info", "Connection gauge collection recovered")
		changed = true
	}
	h.CollectionError = ""
	if old.CounterError != sample.CounterError {
		level, message := "info", "Kernel counter collection recovered"
		if sample.CounterError != "" {
			level = "warning"
			message = "Kernel counter collection unavailable: " + sample.CounterError
		}
		h.eventLocked(at, "monitor", level, message)
		changed = true
	}
	if old.Pressure != sample.Pressure && (old.At > 0 || sample.Pressure != "healthy") {
		h.eventLocked(at, "capacity", sample.Pressure, "Connection table utilization changed to "+sample.Pressure)
		changed = true
	}
	if sample.DropDelta > 0 {
		h.Data.LastDropAt = sample.At
		if h.LastDropLog.IsZero() || at.Sub(h.LastDropLog) >= time.Minute {
			h.eventLocked(at, "packet-drops", "warning", "Conntrack packet drops increased; inspect capacity, traffic and invalid packets. Drops are not necessarily caused by a full table.")
			h.LastDropLog = at
			changed = true
		}
	}
	if old.Maximum > 0 && old.Maximum != maximum {
		h.eventLocked(at, "capacity-change", "info", "Connection table maximum changed")
		changed = true
	}
	minute := sample.At / 60 * 60
	rows := h.Data.History
	if len(rows) == 0 || rows[len(rows)-1].At < minute {
		rows = append(rows, conntrackHealthBucket{At: minute})
	}
	bucket := &rows[len(rows)-1]
	if count > bucket.PeakCount {
		bucket.PeakCount = count
	}
	if sample.Usage > bucket.PeakPercent {
		bucket.PeakPercent = sample.Usage
	}
	bucket.Drops += sample.DropDelta
	bucket.Samples++
	first := 0
	for first < len(rows) && rows[first].At < sample.At-7*86400 {
		first++
	}
	if first > 0 {
		rows = append([]conntrackHealthBucket{}, rows[first:]...)
	}
	if len(rows) > conntrackHistoryLimit {
		rows = append([]conntrackHealthBucket{}, rows[len(rows)-conntrackHistoryLimit:]...)
	}
	h.Data.History = rows
	if h.LastSave.IsZero() || at.Sub(h.LastSave) >= time.Minute || changed {
		h.persistLocked(at)
	}
}
func (h *conntrackHealth) persistLocked(now time.Time) {
	if h.ReadOnly || h.LoadFailed {
		return
	}
	h.LastSave = now
	if err := saveTelemetryJSON(h.Path, h.Data); err != nil {
		h.StorageError = "Connection history could not be saved; samples remain in memory."
	} else {
		h.StorageError = ""
	}
}
func (h *conntrackHealth) sample(ctx context.Context) {
	at := time.Now()
	count, maximum, buckets, err := readConntrackGauge()
	if err != nil {
		h.mu.Lock()
		if h.CollectionError != err.Error() {
			h.CollectionError = err.Error()
			h.eventLocked(at, "monitor", "warning", "Connection gauge collection unavailable: "+err.Error())
			h.persistLocked(at)
		}
		h.mu.Unlock()
		return
	}
	deadline, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	counters, counterErr := readConntrackCounters(deadline)
	if ctx.Err() != nil {
		return
	}
	h.record(at, count, maximum, buckets, counters, counterErr)
}
func (h *conntrackHealth) start() {
	if h.ReadOnly {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.Cancel = cancel
	h.Done = make(chan struct{})
	go func() {
		defer close(h.Done)
		h.sample(ctx)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.sample(ctx)
			}
		}
	}()
}
func (h *conntrackHealth) close() {
	if h == nil {
		return
	}
	h.CloseOnce.Do(func() {
		if h.Cancel != nil {
			h.Cancel()
			<-h.Done
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.persistLocked(time.Now())
	})
}
func (h *conntrackHealth) summaryLocked(now time.Time) conntrackHealthSummary {
	out := conntrackHealthSummary{conntrackHealthSample: h.Data.Latest, Ready: h.Data.Latest.At > 0, LastDropAt: h.Data.LastDropAt, RecentDrops: h.Data.LastDropAt > 0 && now.Unix()-h.Data.LastDropAt < 60, BootMaximum: h.BootMaximum, BootBuckets: h.BootBuckets, SampleSeconds: 5, WarningPercent: 50, CriticalPercent: 75, EmergencyPercent: 90, CollectionError: h.CollectionError, StorageError: h.StorageError}
	for _, b := range h.Data.History {
		if b.At >= now.Unix()-86400 {
			if b.PeakCount > out.PeakCount24h {
				out.PeakCount24h = b.PeakCount
			}
			if b.PeakPercent > out.PeakUsage24h {
				out.PeakUsage24h = b.PeakPercent
			}
		}
	}
	if out.Ready && now.Unix()-out.At > 20 && out.CollectionError == "" {
		out.CollectionError = "Connection monitor samples are stale"
	}
	return out
}
func (h *conntrackHealth) summary() conntrackHealthSummary {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.summaryLocked(time.Now())
}
func (s *Server) conntrackHealthAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/conntrack/health" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	h := s.ConntrackHealth
	if h == nil {
		fail(w, 503, errors.New("connection monitor is starting"))
		return true
	}
	window := r.URL.Query().Get("window")
	seconds := int64(86400)
	switch window {
	case "", "day":
	case "hour":
		seconds = 3600
	case "week":
		seconds = 7 * 86400
	default:
		fail(w, 400, errors.New("choose hour, day or week history"))
		return true
	}
	now := time.Now()
	h.mu.Lock()
	summary := h.summaryLocked(now)
	rows := []conntrackHealthBucket{}
	for _, row := range h.Data.History {
		if row.At >= now.Unix()-seconds {
			rows = append(rows, row)
		}
	}
	events := append([]conntrackHealthEvent{}, h.Data.Events...)
	firstSeen := h.Data.FirstSeen
	h.mu.Unlock()
	replyDashboardConfig(w, r, map[string]any{"summary": summary, "history": rows, "events": events, "firstSeen": firstSeen, "now": now.Unix(), "window": seconds, "bucketSeconds": 60, "retentionDays": 7})
	return true
}
func readConntrackBootTargets() (maximum, buckets uint64) {
	raw, err := os.ReadFile("/etc/sysctl.d/99-fiber-conntrack-capacity.conf")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.SplitN(line, "#", 2)[0]
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(key) {
		case "net.netfilter.nf_conntrack_max":
			maximum = n
		case "net.netfilter.nf_conntrack_buckets":
			buckets = n
		}
	}
	return
}

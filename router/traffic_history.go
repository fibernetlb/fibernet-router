package main

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

var trafficPeriods = []struct {
	Key, Label   string
	Step, Window int64
}{
	{"daily", "Daily", 300, 86400}, {"weekly", "Weekly", 1800, 7 * 86400},
	{"monthly", "Monthly", 7200, 31 * 86400}, {"yearly", "Yearly", 86400, 366 * 86400},
}

type trafficBucket struct {
	At      int64   `json:"at"`
	Seconds float64 `json:"seconds"`
	RxBits  float64 `json:"rxBits"`
	TxBits  float64 `json:"txBits"`
}
type trafficInterface struct {
	FirstSeen int64                      `json:"firstSeen"`
	LastSeen  int64                      `json:"lastSeen"`
	Periods   map[string][]trafficBucket `json:"periods"`
}
type trafficDisk struct {
	Version    int                          `json:"version"`
	Interfaces map[string]*trafficInterface `json:"interfaces"`
}
type trafficHistory struct {
	GraphAllowed func(string) bool
	mu           sync.Mutex
	Path         string
	ReadOnly     bool
	Data         trafficDisk
	Previous     Metrics
	LastSave     time.Time
	StorageError string
	loadFailed   bool
}

func saveTelemetryJSON(path string, v any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".natdeck-telemetry-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = json.NewEncoder(f).Encode(v); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
func newTrafficHistory(path string, readOnly bool) *trafficHistory {
	h := &trafficHistory{Path: path, ReadOnly: readOnly, Data: trafficDisk{Version: 1, Interfaces: map[string]*trafficInterface{}}}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return h
	}
	if err != nil {
		h.loadFailed = true
		h.StorageError = "Traffic history could not be loaded; existing file will not be overwritten."
		return h
	}
	defer f.Close()
	var data trafficDisk
	if err = json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(&data); err == nil {
		err = validateTrafficDisk(data)
	}
	if err != nil {
		h.loadFailed = true
		h.StorageError = "Traffic history is unreadable; existing file preserved. New samples remain in memory."
		return h
	}
	h.Data = data
	return h
}
func validateTrafficDisk(d trafficDisk) error {
	if d.Version != 1 || d.Interfaces == nil || len(d.Interfaces) > 256 {
		return errors.New("invalid traffic history")
	}
	for name, in := range d.Interfaces {
		if !ifacePattern.MatchString(name) || in == nil || in.Periods == nil {
			return errors.New("invalid history interface")
		}
		for _, period := range trafficPeriods {
			rows := in.Periods[period.Key]
			if len(rows) > int(period.Window/period.Step)+2 {
				return errors.New("history capacity exceeded")
			}
			var last int64 = -1
			for _, b := range rows {
				if b.At <= last || b.At%period.Step != 0 || b.Seconds <= 0 || b.Seconds > float64(period.Step)+.01 || b.RxBits < 0 || b.TxBits < 0 || math.IsNaN(b.RxBits) || math.IsNaN(b.TxBits) || math.IsInf(b.RxBits, 0) || math.IsInf(b.TxBits, 0) {
					return errors.New("invalid history bucket")
				}
				last = b.At
			}
		}
	}
	return nil
}
func (h *trafficHistory) record(m Metrics) {
	h.mu.Lock()
	defer h.mu.Unlock()
	previous := map[string]InterfaceMetric{}
	for _, v := range h.Previous.Interfaces {
		previous[v.Name] = v
	}
	dt := m.At.Sub(h.Previous.At).Seconds()
	for _, v := range m.Interfaces {
		if !ifacePattern.MatchString(v.Name) || (h.GraphAllowed != nil && !h.GraphAllowed(v.Name)) {
			continue
		}
		in := h.Data.Interfaces[v.Name]
		if in == nil {
			if len(h.Data.Interfaces) >= 256 {
				continue
			}
			in = &trafficInterface{FirstSeen: m.At.Unix(), Periods: map[string][]trafficBucket{}}
			h.Data.Interfaces[v.Name] = in
		}
		in.LastSeen = m.At.Unix()
		old, ok := previous[v.Name]
		if !ok || dt <= 0 || dt > 30 || v.Index != old.Index || v.RxBytes < old.RxBytes || v.TxBytes < old.TxBytes {
			continue
		}
		rx := float64(v.RxBytes-old.RxBytes) * 8 / dt
		tx := float64(v.TxBytes-old.TxBytes) * 8 / dt
		for _, p := range trafficPeriods {
			rows := in.Periods[p.Key]
			for from := h.Previous.At.UnixNano(); from < m.At.UnixNano(); {
				step := p.Step * int64(time.Second)
				at := from / step * step
				end := at + step
				if end > m.At.UnixNano() {
					end = m.At.UnixNano()
				}
				seconds := float64(end-from) / float64(time.Second)
				if len(rows) == 0 || rows[len(rows)-1].At < at/int64(time.Second) {
					rows = append(rows, trafficBucket{At: at / int64(time.Second)})
				}
				// A backward wall-clock adjustment must not corrupt sorted history.
				if rows[len(rows)-1].At == at/int64(time.Second) {
					b := &rows[len(rows)-1]
					remaining := float64(p.Step) - b.Seconds
					if seconds > remaining {
						seconds = math.Max(0, remaining)
					}
					b.Seconds += seconds
					b.RxBits += rx * seconds
					b.TxBits += tx * seconds
				}
				from = end
			}
			cutoff := m.At.Unix() - p.Window - p.Step
			first := 0
			for first < len(rows) && rows[first].At < cutoff {
				first++
			}
			if first > 0 {
				rows = append([]trafficBucket{}, rows[first:]...)
			}
			max := int(p.Window/p.Step) + 2
			if len(rows) > max {
				rows = append([]trafficBucket{}, rows[len(rows)-max:]...)
			}
			in.Periods[p.Key] = rows
		}
	}
	for name, in := range h.Data.Interfaces {
		if m.At.Unix()-in.LastSeen > 366*86400 {
			delete(h.Data.Interfaces, name)
		}
	}
	h.Previous = Metrics{At: m.At, Interfaces: append([]InterfaceMetric{}, m.Interfaces...)}
	if !h.ReadOnly && !h.loadFailed && (h.LastSave.IsZero() || m.At.Sub(h.LastSave) >= 5*time.Minute) {
		h.persistLocked(m.At)
	}
}
func (h *trafficHistory) persistLocked(now time.Time) {
	if h.ReadOnly || h.loadFailed {
		return
	}
	h.LastSave = now
	if err := saveTelemetryJSON(h.Path, h.Data); err != nil {
		h.StorageError = "Traffic history could not be saved; samples are currently in memory."
	} else {
		h.StorageError = ""
		h.LastSave = now
	}
}
func (h *trafficHistory) flush() { h.mu.Lock(); defer h.mu.Unlock(); h.persistLocked(time.Now()) }

type trafficPoint struct {
	At      int64   `json:"at"`
	In      float64 `json:"in"`
	Out     float64 `json:"out"`
	Seconds float64 `json:"seconds"`
}
type trafficGraph struct {
	Key        string         `json:"key"`
	Label      string         `json:"label"`
	Step       int64          `json:"step"`
	Window     int64          `json:"window"`
	Points     []trafficPoint `json:"points"`
	MaxIn      float64        `json:"maxIn"`
	AvgIn      float64        `json:"avgIn"`
	CurrentIn  float64        `json:"currentIn"`
	MaxOut     float64        `json:"maxOut"`
	AvgOut     float64        `json:"avgOut"`
	CurrentOut float64        `json:"currentOut"`
	Coverage   float64        `json:"coverage"`
}

func (h *trafficHistory) view(name string, now time.Time) any {
	h.mu.Lock()
	defer h.mu.Unlock()
	inventory := []map[string]any{}
	names := []string{}
	for n := range h.Data.Interfaces {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v := h.Data.Interfaces[n]
		inventory = append(inventory, map[string]any{"name": n, "firstSeen": v.FirstSeen, "lastSeen": v.LastSeen, "present": now.Unix()-v.LastSeen < 15})
	}
	graphs := []trafficGraph{}
	var firstSeen int64
	if v := h.Data.Interfaces[name]; v != nil {
		firstSeen = v.FirstSeen
		for _, p := range trafficPeriods {
			g := trafficGraph{Key: p.Key, Label: p.Label, Step: p.Step, Window: p.Window, Points: []trafficPoint{}}
			var bitsIn, bitsOut float64
			for _, b := range v.Periods[p.Key] {
				if b.At+p.Step <= now.Unix()-p.Window || b.At > now.Unix() || b.Seconds <= 0 {
					continue
				}
				pt := trafficPoint{At: b.At, In: b.RxBits / b.Seconds, Out: b.TxBits / b.Seconds, Seconds: b.Seconds}
				g.Points = append(g.Points, pt)
				g.MaxIn = math.Max(g.MaxIn, pt.In)
				g.MaxOut = math.Max(g.MaxOut, pt.Out)
				bitsIn += b.RxBits
				bitsOut += b.TxBits
				g.Coverage += b.Seconds
			}
			if g.Coverage > 0 {
				g.AvgIn = bitsIn / g.Coverage
				g.AvgOut = bitsOut / g.Coverage
			}
			if len(g.Points) > 0 {
				last := g.Points[len(g.Points)-1]
				g.CurrentIn = last.In
				g.CurrentOut = last.Out
			}
			graphs = append(graphs, g)
		}
	}
	return map[string]any{"interface": name, "firstSeen": firstSeen, "now": now.Unix(), "interfaces": inventory, "graphs": graphs, "storageError": h.StorageError}
}
func (s *Server) trafficHistoryAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/traffic-history" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	name := r.URL.Query().Get("interface")
	if name != "" && !ifacePattern.MatchString(name) {
		fail(w, 400, errors.New("select a valid interface"))
		return true
	}
	if s.TrafficHistory == nil {
		fail(w, 503, errors.New("traffic history is starting"))
		return true
	}
	reply(w, s.TrafficHistory.view(name, time.Now()))
	return true
}

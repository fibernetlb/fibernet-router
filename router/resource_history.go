package main

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"sync"
	"time"
)

type resourceBucket struct {
	At      int64     `json:"at"`
	Seconds []float64 `json:"seconds"`
	Totals  []float64 `json:"totals"`
}
type resourceDisk struct {
	Version   int                         `json:"version"`
	FirstSeen int64                       `json:"firstSeen"`
	LastSeen  int64                       `json:"lastSeen"`
	Periods   map[string][]resourceBucket `json:"periods"`
}
type resourceHistory struct {
	GraphAllowed func(string) bool
	GraphStarted func(string) int64
	GraphReset   [resourceMetricCount]bool
	mu           sync.Mutex
	Path         string
	ReadOnly     bool
	Data         resourceDisk
	Previous     resourceObservation
	Sampler      resourceGaugeSampler
	LastSave     time.Time
	StorageError string
	loadFailed   bool
}

func newResourceHistory(path string, readOnly bool) *resourceHistory {
	h := &resourceHistory{Path: path, ReadOnly: readOnly, Data: resourceDisk{Version: 1, Periods: map[string][]resourceBucket{}}}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return h
	}
	if err != nil {
		h.loadFailed = true
		h.StorageError = "Resource history could not be loaded; existing file will not be overwritten."
		return h
	}
	defer f.Close()
	var data resourceDisk
	decoder := json.NewDecoder(io.LimitReader(f, 8<<20))
	if err = decoder.Decode(&data); err == nil {
		err = validateResourceDisk(data)
	}
	if err == nil {
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			err = errors.New("trailing resource history data")
		}
	}
	if err != nil {
		h.loadFailed = true
		h.StorageError = "Resource history is unreadable; existing file preserved. New samples remain in memory."
		return h
	}
	h.Data = data
	return h
}

func validateResourceDisk(data resourceDisk) error {
	if data.Version != 1 || data.Periods == nil || data.FirstSeen < 0 || data.LastSeen < data.FirstSeen {
		return errors.New("invalid resource history")
	}
	if len(data.Periods) > len(trafficPeriods) {
		return errors.New("invalid resource periods")
	}
	for name := range data.Periods {
		known := false
		for _, p := range trafficPeriods {
			if p.Key == name {
				known = true
			}
		}
		if !known {
			return errors.New("unknown resource period")
		}
	}
	for _, p := range trafficPeriods {
		rows := data.Periods[p.Key]
		if len(rows) > int(p.Window/p.Step)+2 {
			return errors.New("resource history capacity exceeded")
		}
		last := int64(-1)
		for _, b := range rows {
			if b.At <= last || b.At%p.Step != 0 || len(b.Seconds) != resourceMetricCount || len(b.Totals) != resourceMetricCount {
				return errors.New("invalid resource bucket")
			}
			observed := false
			for i, seconds := range b.Seconds {
				if !resourceFinite(seconds) || seconds > float64(p.Step)+.01 || !resourceFinite(b.Totals[i]) || seconds == 0 && b.Totals[i] != 0 {
					return errors.New("invalid resource values")
				}
				if seconds > 0 {
					observed = true
					if i <= resourcePeakCPU && b.Totals[i]/seconds > 100.000001 {
						return errors.New("invalid CPU percentage")
					}
				}
			}
			if !observed {
				return errors.New("empty resource bucket")
			}
			last = b.At
		}
	}
	return nil
}

func (h *resourceHistory) recordSystem(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recordLocked(h.Sampler.sample(now))
}
func (h *resourceHistory) record(sample resourceObservation) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recordLocked(sample)
}
func (h *resourceHistory) recordLocked(sample resourceObservation) {
	if h.GraphAllowed != nil {
		for _, d := range resourceDescriptions {
			if !h.GraphAllowed(d.Key) {
				for _, i := range resourceFields(d.Key) {
					sample.Values[i] = nil
				}
			}
		}
	}
	valid := false
	for i, v := range sample.Values {
		if v != nil && resourceFinite(*v) && (i > resourcePeakCPU || *v <= 100) {
			valid = true
		} else {
			sample.Values[i] = nil
		}
	}
	if sample.At.IsZero() || sample.At.Unix() < 0 {
		return
	}
	if !h.Previous.At.IsZero() && !sample.At.After(h.Previous.At) {
		return
	}
	if valid {
		if h.Data.FirstSeen == 0 {
			h.Data.FirstSeen = sample.At.Unix()
		}
		if sample.At.Unix() > h.Data.LastSeen {
			h.Data.LastSeen = sample.At.Unix()
		}
	}
	dt := sample.At.Sub(h.Previous.At).Seconds()
	if valid && !h.Previous.At.IsZero() && dt > 0 && dt <= 30 {
		for _, p := range trafficPeriods {
			rows := h.Data.Periods[p.Key]
			for from := h.Previous.At.UnixNano(); from < sample.At.UnixNano(); {
				step := p.Step * int64(time.Second)
				at := from / step * step
				end := at + step
				if end > sample.At.UnixNano() {
					end = sample.At.UnixNano()
				}
				seconds := float64(end-from) / float64(time.Second)
				if len(rows) == 0 || rows[len(rows)-1].At < at/int64(time.Second) {
					rows = append(rows, resourceBucket{At: at / int64(time.Second), Seconds: make([]float64, resourceMetricCount), Totals: make([]float64, resourceMetricCount)})
				}
				if rows[len(rows)-1].At == at/int64(time.Second) {
					b := &rows[len(rows)-1]
					for i, v := range sample.Values {
						if v == nil || h.GraphReset[i] {
							continue
						}
						value := *v
						if i > resourcePeakCPU {
							previous := h.Previous.Values[i]
							if previous == nil {
								continue
							}
							value = (*previous + value) / 2
						}
						duration := math.Min(seconds, math.Max(0, float64(p.Step)-b.Seconds[i]))
						amount := value * duration
						if resourceFinite(amount) && resourceFinite(b.Totals[i]+amount) {
							b.Seconds[i] += duration
							b.Totals[i] += amount
						}
					}
				}
				if len(rows) > 0 {
					b := rows[len(rows)-1]
					observed := false
					for _, seconds := range b.Seconds {
						if seconds > 0 {
							observed = true
							break
						}
					}
					if !observed {
						rows = rows[:len(rows)-1]
					}
				}
				from = end
			}
			cutoff := sample.At.Unix() - p.Window - p.Step
			first := 0
			for first < len(rows) && rows[first].At < cutoff {
				first++
			}
			if first > 0 {
				rows = append([]resourceBucket{}, rows[first:]...)
			}
			max := int(p.Window/p.Step) + 2
			if len(rows) > max {
				rows = append([]resourceBucket{}, rows[len(rows)-max:]...)
			}
			h.Data.Periods[p.Key] = rows
		}
	}
	h.Previous = sample
	h.GraphReset = [resourceMetricCount]bool{}
	if valid && !h.ReadOnly && !h.loadFailed && (h.LastSave.IsZero() || sample.At.Sub(h.LastSave) >= 5*time.Minute) {
		h.persistLocked(sample.At)
	}
}
func (h *resourceHistory) persistLocked(now time.Time) {
	if h.ReadOnly || h.loadFailed {
		return
	}
	h.LastSave = now
	if err := saveTelemetryJSON(h.Path, h.Data); err != nil {
		h.StorageError = "Resource history could not be saved; samples are currently in memory."
	} else {
		h.StorageError = ""
	}
}
func (h *resourceHistory) flush() { h.mu.Lock(); defer h.mu.Unlock(); h.persistLocked(time.Now()) }

type resourceDescription struct {
	Key, Label, Unit string
	Fields           []int
	Capacity         int
}

var resourceDescriptions = []resourceDescription{
	{"cpu", "CPU", "percent", []int{resourceCPU, resourcePeakCPU}, -1},
	{"ram", "RAM", "bytes", []int{resourceMemoryUsed, resourceMemoryAvailable}, resourceMemoryTotal},
	{"swap", "Swap", "bytes", []int{resourceSwapUsed}, resourceSwapTotal},
	{"load", "Load", "load", []int{resourceLoad1, resourceLoad5, resourceLoad15}, -1},
}
var resourceLabels = [resourceMetricCount]string{"CPU", "Peak core", "Used", "Available", "Total RAM", "Used", "Total swap", "1 min", "5 min", "15 min"}

type resourceSavedPoint struct {
	At      int64              `json:"at"`
	Values  map[string]float64 `json:"values"`
	Seconds float64            `json:"seconds"`
}
type resourceSavedSeries struct {
	Key       string  `json:"key"`
	Label     string  `json:"label"`
	Max       float64 `json:"max"`
	Average   float64 `json:"average"`
	Current   float64 `json:"current"`
	CurrentAt int64   `json:"currentAt"`
	Coverage  float64 `json:"coverage"`
}
type resourceSavedGraph struct {
	Key      string                `json:"key"`
	Label    string                `json:"label"`
	Step     int64                 `json:"step"`
	Window   int64                 `json:"window"`
	Points   []resourceSavedPoint  `json:"points"`
	Series   []resourceSavedSeries `json:"series"`
	Coverage float64               `json:"coverage"`
	Capacity float64               `json:"capacity"`
}
type resourceSavedGroup struct {
	Key    string               `json:"key"`
	Label  string               `json:"label"`
	Unit   string               `json:"unit"`
	Graphs []resourceSavedGraph `json:"graphs"`
}
type resourceSavedView struct {
	FirstSeen    int64                `json:"firstSeen"`
	LastSeen     int64                `json:"lastSeen"`
	Now          int64                `json:"now"`
	Resources    []resourceSavedGroup `json:"resources"`
	StorageError string               `json:"storageError"`
}

func (h *resourceHistory) view(resource, period string, now time.Time) resourceSavedView {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := resourceSavedView{FirstSeen: h.Data.FirstSeen, LastSeen: h.Data.LastSeen, Now: now.Unix(), Resources: []resourceSavedGroup{}, StorageError: h.StorageError}
	if resource != "all" && h.GraphStarted != nil {
		if started := h.GraphStarted(resource); started > out.FirstSeen {
			out.FirstSeen = started
		}
	}
	for _, description := range resourceDescriptions {
		if h.GraphAllowed != nil && !h.GraphAllowed(description.Key) {
			continue
		}
		if resource != "all" && resource != description.Key {
			continue
		}
		group := resourceSavedGroup{Key: description.Key, Label: description.Label, Unit: description.Unit, Graphs: []resourceSavedGraph{}}
		for _, p := range trafficPeriods {
			if period != "" && p.Key != period {
				continue
			}
			graph := resourceSavedGraph{Key: p.Key, Label: p.Label, Step: p.Step, Window: p.Window, Points: []resourceSavedPoint{}, Series: []resourceSavedSeries{}}
			sums := make([]float64, len(description.Fields))
			for _, field := range description.Fields {
				graph.Series = append(graph.Series, resourceSavedSeries{Key: resourceMetricNames[field], Label: resourceLabels[field]})
			}
			for _, b := range h.Data.Periods[p.Key] {
				if b.At+p.Step <= now.Unix()-p.Window || b.At > now.Unix() {
					continue
				}
				point := resourceSavedPoint{At: b.At, Values: map[string]float64{}}
				for i, field := range description.Fields {
					if b.Seconds[field] <= 0 {
						continue
					}
					v := b.Totals[field] / b.Seconds[field]
					point.Values[resourceMetricNames[field]] = v
					point.Seconds = math.Max(point.Seconds, b.Seconds[field])
					stat := &graph.Series[i]
					stat.Max = math.Max(stat.Max, v)
					stat.Coverage += b.Seconds[field]
					stat.Current = v
					stat.CurrentAt = b.At
					sums[i] += b.Totals[field]
				}
				if description.Capacity >= 0 && b.Seconds[description.Capacity] > 0 {
					graph.Capacity = math.Max(graph.Capacity, b.Totals[description.Capacity]/b.Seconds[description.Capacity])
				}
				if len(point.Values) > 0 {
					graph.Points = append(graph.Points, point)
					graph.Coverage += point.Seconds
				}
			}
			for i := range graph.Series {
				if graph.Series[i].Coverage > 0 {
					graph.Series[i].Average = sums[i] / graph.Series[i].Coverage
				}
			}
			group.Graphs = append(group.Graphs, graph)
		}
		out.Resources = append(out.Resources, group)
	}
	return out
}
func (s *Server) resourceHistoryAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/resource-history" {
		return false
	}
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, errors.New("use GET"))
		return true
	}
	resource := r.URL.Query().Get("resource")
	if resource == "" {
		resource = "all"
	}
	known := resource == "all"
	for _, d := range resourceDescriptions {
		if resource == d.Key {
			known = true
		}
	}
	if !known {
		fail(w, 400, errors.New("select CPU, RAM, swap or load history"))
		return true
	}
	period := r.URL.Query().Get("period")
	valid := period == ""
	for _, p := range trafficPeriods {
		if period == p.Key {
			valid = true
		}
	}
	if !valid {
		fail(w, 400, errors.New("select Daily, Weekly, Monthly or Yearly history"))
		return true
	}
	if s.ResourceHistory == nil {
		fail(w, 503, errors.New("resource history is starting"))
		return true
	}
	reply(w, s.ResourceHistory.view(resource, period, time.Now()))
	return true
}

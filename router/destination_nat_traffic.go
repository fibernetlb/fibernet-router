package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type destinationCounter struct {
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
	Handle  uint64 `json:"handle"`
}
type destinationTrafficRow struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Index      int     `json:"index"`
	Disabled   bool    `json:"disabled"`
	Ready      bool    `json:"ready"`
	InMbps     float64 `json:"inMbps"`
	OutMbps    float64 `json:"outMbps"`
	InBytes    uint64  `json:"inBytes"`
	OutBytes   uint64  `json:"outBytes"`
	InPackets  uint64  `json:"inPackets"`
	OutPackets uint64  `json:"outPackets"`
}
type destinationTraffic struct {
	mu         sync.Mutex
	History    *trafficHistory
	At         time.Time
	Rows       []destinationTrafficRow
	Unassigned destinationTrafficRow
	Error      string
	Previous   map[string]destinationCounter
	Revision   string
	Cancel     context.CancelFunc
	Done       chan struct{}
	Once       sync.Once
}

func newDestinationTraffic(path string, readOnly bool) *destinationTraffic {
	return &destinationTraffic{History: newTrafficHistory(path, readOnly), Previous: map[string]destinationCounter{}, Rows: []destinationTrafficRow{}}
}
func destinationTrafficIDs(c Config) []string {
	ids := []string{}
	seen := map[string]bool{}
	for _, r := range c.DestinationNATRules {
		id := destinationNATSeriesID(r)
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	sort.Strings(ids)
	return ids
}
func destinationTrafficNFT(c Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s {\n comment %q\n", destinationTrafficTable, destinationTrafficOwner)
	ids := destinationTrafficIDs(c)
	for _, id := range append(append([]string{}, ids...), "unassigned") {
		fmt.Fprintf(&b, " counter %s_in {}\n counter %s_out {}\n chain c_%s {\n ct direction original counter name %s_in return\n ct direction reply counter name %s_out return\n }\n", id, id, id, id, id)
	}
	// A hash-map lookup avoids walking every rule for every established packet.
	if len(ids) > 0 {
		b.WriteString(" map owners { type ct_label : verdict; elements = { ")
		for i, id := range ids {
			if i > 0 {
				b.WriteString(", ")
			}
			value := uint64(0)
			fmt.Sscanf(id[1:], "%x", &value)
			fmt.Fprintf(&b, "%s : goto c_%s", dnatLabelCode(value), id)
		}
		b.WriteString(" } }\n")
	}
	b.WriteString(" chain account {\n")
	if len(ids) > 0 {
		fmt.Fprintf(&b, " ct label & %s vmap @owners\n", dnatLabelBits(32, 127))
	}
	b.WriteString(" jump c_unassigned\n }\n")
	for _, hook := range []struct {
		Name, Hook string
		Priority   int
	}{{"forwarded", "postrouting", 110}, {"local", "input", 10}} {
		fmt.Fprintf(&b, " chain %s { type filter hook %s priority %d; policy accept;\n ct status dnat ct mark & 0xffff0000 == 0x4e460000 jump account\n }\n", hook.Name, hook.Hook, hook.Priority)
	}
	b.WriteString("}\n")
	return b.String()
}

// The bounded read includes only our small telemetry table, never conntrack.
func destinationNFT(ctx context.Context, input string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(input)
	var out, stderr bytes.Buffer
	cmd.Stdout = &boundedDNATWriter{B: &out, Limit: 2 << 20}
	cmd.Stderr = &boundedDNATWriter{B: &stderr, Limit: 8192}
	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("DNAT traffic counters: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

type boundedDNATWriter struct {
	B     *bytes.Buffer
	Limit int
}

func (w *boundedDNATWriter) Write(p []byte) (int, error) {
	if len(p) > w.Limit-w.B.Len() {
		return 0, errors.New("telemetry output exceeds safe bound")
	}
	return w.B.Write(p)
}
func readDestinationCounters(ctx context.Context) (map[string]destinationCounter, error) {
	raw, err := destinationNFT(ctx, "", "-j", "-a", "list", "counters", "table", "ip", destinationTrafficTable)
	if err != nil {
		return nil, err
	}
	var doc struct {
		NFTables []struct {
			Counter *struct {
				Name string `json:"name"`
				destinationCounter
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	result := map[string]destinationCounter{}
	for _, v := range doc.NFTables {
		if v.Counter != nil {
			result[v.Counter.Name] = v.Counter.destinationCounter
		}
	}
	return result, nil
}
func ensureDestinationTraffic(ctx context.Context, c Config) error {
	raw, err := destinationNFT(ctx, "", "-j", "list", "table", "ip", destinationTrafficTable)
	exists := err == nil
	if exists {
		var doc struct {
			NFTables []struct {
				Table *struct {
					Comment string `json:"comment"`
				} `json:"table"`
			} `json:"nftables"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			return errors.New("cannot verify DNAT telemetry table ownership")
		}
		owned := false
		for _, v := range doc.NFTables {
			if v.Table != nil && v.Table.Comment == destinationTrafficOwner {
				owned = true
			}
		}
		if !owned {
			return errors.New("DNAT telemetry table belongs to another application")
		}
	}
	if !exists { // Distinguish missing table from permission/communication failures.
		tables, e := destinationNFT(ctx, "", "-j", "list", "tables")
		if e != nil {
			return e
		}
		if bytes.Contains(tables, []byte(`"`+destinationTrafficTable+`"`)) {
			return err
		}
	}
	script := destinationTrafficNFT(c)
	if exists {
		script = "delete table ip " + destinationTrafficTable + "\n" + script
	}
	if _, err = destinationNFT(ctx, script, "--check", "-f", "-"); err != nil {
		return err
	}
	_, err = destinationNFT(ctx, script, "-f", "-")
	return err
}
func (h *destinationTraffic) record(at time.Time, c Config, counters map[string]destinationCounter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	dt := at.Sub(h.At).Seconds()
	rows := []destinationTrafficRow{}
	observations := []InterfaceMetric{}
	add := func(id, name string, index int, disabled bool) destinationTrafficRow {
		a, b := counters[id+"_in"], counters[id+"_out"]
		row := destinationTrafficRow{ID: id, Name: name, Index: index, Disabled: disabled, InBytes: a.Bytes, OutBytes: b.Bytes, InPackets: a.Packets, OutPackets: b.Packets}
		x, ok := h.Previous[id+"_in"]
		y, ok2 := h.Previous[id+"_out"]
		if ok && ok2 && dt > 0 && dt <= 30 && a.Handle == x.Handle && b.Handle == y.Handle && a.Bytes >= x.Bytes && b.Bytes >= y.Bytes && a.Packets >= x.Packets && b.Packets >= y.Packets {
			row.Ready = true
			row.InMbps = float64(a.Bytes-x.Bytes) * 8 / dt / 1e6
			row.OutMbps = float64(b.Bytes-y.Bytes) * 8 / dt / 1e6
		}
		observations = append(observations, InterfaceMetric{Name: id, Index: dnatCounterGeneration(a.Handle, b.Handle), RxBytes: a.Bytes, TxBytes: b.Bytes})
		return row
	}
	for i, r := range c.DestinationNATRules {
		rows = append(rows, add(destinationNATSeriesID(r), r.Name, i, r.Disabled))
	}
	h.Unassigned = add("unassigned", "Unassigned older/changed connections", -1, false)
	// Bound archived series while retaining every current rule (max 128).
	h.History.mu.Lock()
	current := map[string]bool{}
	for _, v := range observations {
		current[v.Name] = true
	}
	if len(h.History.Data.Interfaces)+len(observations) > 240 {
		old := []string{}
		for id := range h.History.Data.Interfaces {
			if !current[id] {
				old = append(old, id)
			}
		}
		sort.Slice(old, func(i, j int) bool {
			return h.History.Data.Interfaces[old[i]].LastSeen < h.History.Data.Interfaces[old[j]].LastSeen
		})
		for _, id := range old {
			if len(h.History.Data.Interfaces) <= 240-len(observations) {
				break
			}
			delete(h.History.Data.Interfaces, id)
		}
	}
	h.History.mu.Unlock()
	h.History.record(Metrics{At: at, Interfaces: observations})
	h.Rows = rows
	h.Previous = map[string]destinationCounter{}
	for k, v := range counters {
		h.Previous[k] = v
	}
	h.At = at
	h.Error = ""
}
func (s *Server) sampleDestinationTraffic(ctx context.Context) {
	h := s.DestinationTraffic
	if h == nil || !lockTelemetry(ctx, &s.Engine.mu) {
		return
	}
	defer s.Engine.mu.Unlock()
	c := s.Engine.Current
	if s.Engine.Pending != nil {
		c = s.Engine.Pending.Proposed
	}
	ids := strings.Join(destinationTrafficIDs(c), ",")
	batch, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	h.mu.Lock()
	revision := h.Revision
	h.mu.Unlock()
	var err error
	if revision != "ready:"+ids {
		err = ensureDestinationTraffic(batch, c)
		if err == nil {
			h.mu.Lock()
			h.Revision = "ready:" + ids
			h.Previous = map[string]destinationCounter{}
			h.History.mu.Lock()
			h.History.Previous = Metrics{}
			h.History.mu.Unlock()
			h.mu.Unlock()
		}
	}
	var counters map[string]destinationCounter
	if err == nil {
		counters, err = readDestinationCounters(batch)
	}
	if err == nil {
		for _, id := range append(destinationTrafficIDs(c), "unassigned") {
			if _, ok := counters[id+"_in"]; !ok {
				err = errors.New("missing DNAT input counter")
			}
			if _, ok := counters[id+"_out"]; !ok {
				err = errors.New("missing DNAT reply counter")
			}
		}
	}
	if err != nil {
		h.mu.Lock()
		h.Error = err.Error()
		h.Revision = ""
		h.mu.Unlock()
		return
	}
	h.record(time.Now(), c, counters)
}
func (s *Server) startDestinationTraffic() {
	h := s.DestinationTraffic
	if h == nil || h.History.ReadOnly {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.Cancel = cancel
	h.Done = make(chan struct{})
	go func() {
		defer close(h.Done)
		s.sampleDestinationTraffic(ctx)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.sampleDestinationTraffic(ctx)
			}
		}
	}()
}
func (h *destinationTraffic) close() {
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
func (s *Server) destinationTrafficAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/destination-nat/traffic" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	h := s.DestinationTraffic
	if h == nil {
		fail(w, 503, errors.New("Destination NAT traffic monitor is starting"))
		return true
	}
	h.mu.Lock()
	rows := append([]destinationTrafficRow{}, h.Rows...)
	unassigned, at, collectionError := h.Unassigned, h.At, h.Error
	h.mu.Unlock()
	id := r.URL.Query().Get("rule")
	valid := id == "" || id == "unassigned"
	for _, row := range rows {
		valid = valid || row.ID == id
	}
	if !valid {
		fail(w, 404, errors.New("select a current Destination NAT rule"))
		return true
	}
	if !at.IsZero() && time.Since(at) > 20*time.Second && collectionError == "" {
		collectionError = "Destination NAT traffic samples are stale"
	}
	history := h.History.view(id, time.Now()).(map[string]any)
	reply(w, map[string]any{"rules": rows, "unassigned": unassigned, "at": smartTrafficUnix(at), "sampleSeconds": 5, "collectionError": collectionError, "storageError": history["storageError"], "graphs": history["graphs"], "firstSeen": history["firstSeen"], "now": history["now"]})
	return true
}
func destinationTrafficPath(dir string) string {
	return filepath.Join(dir, "destination-nat-history.json")
}

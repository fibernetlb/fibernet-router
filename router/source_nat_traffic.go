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

type sourceCounter struct {
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
	Handle  uint64 `json:"handle"`
}
type sourceTrafficRow struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Index            int     `json:"index"`
	Disabled         bool    `json:"disabled"`
	Ready            bool    `json:"ready"`
	RecoveredInMbps  float64 `json:"recoveredInMbps"`
	RecoveredOutMbps float64 `json:"recoveredOutMbps"`
	InMbps           float64 `json:"inMbps"`
	OutMbps          float64 `json:"outMbps"`
	InBytes          uint64  `json:"inBytes"`
	OutBytes         uint64  `json:"outBytes"`
	InPackets        uint64  `json:"inPackets"`
	OutPackets       uint64  `json:"outPackets"`
}
type sourceTraffic struct {
	mu                   sync.Mutex
	History              *trafficHistory
	At                   time.Time
	Rows                 []sourceTrafficRow
	Unassigned           sourceTrafficRow
	RecoveredConnections uint64
	SampleSeconds        float64
	Error                string
	Previous             map[string]sourceCounter
	Revision             string
	Cancel               context.CancelFunc
	Done                 chan struct{}
	Once                 sync.Once
}

func newSourceTraffic(path string, readOnly bool) *sourceTraffic {
	return &sourceTraffic{History: newTrafficHistory(path, readOnly), Previous: map[string]sourceCounter{}, Rows: []sourceTrafficRow{}}
}
func sourceTrafficIDs(c Config) []string {
	ids := []string{}
	seen := map[string]bool{}
	for _, r := range c.SourceNATRules {
		id := sourceNATSeriesID(r)
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	sort.Strings(ids)
	return ids
}
func sourceTrafficNFT(c Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s {\n comment %q\n", sourceTrafficTable, sourceTrafficOwner)
	b.WriteString(sourceRecoveryNFT(c))
	ids := sourceTrafficIDs(c)
	for _, id := range append(append([]string{}, ids...), "unassigned") {
		fmt.Fprintf(&b, " counter %s_in {}\n counter %s_out {}\n chain c_%s {\n ct direction reply counter name %s_in return\n ct direction original counter name %s_out return\n }\n", id, id, id, id, id)
	}
	for _, id := range ids {
		fmt.Fprintf(&b, " counter %s_legacy_in {}\n counter %s_legacy_out {}\n chain l_%s {\n ct direction reply counter name %s_legacy_in\n ct direction original counter name %s_legacy_out\n goto c_%s\n }\n", id, id, id, id, id, id)
	}
	// A hash-map lookup avoids walking every rule for every established packet.
	if len(ids) > 0 {
		b.WriteString(" map owners { type ct_label : verdict; elements = { ")
		for i, id := range ids {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%s : goto c_%s, %s : goto l_%s", sourceLabelCode(id), id, sourceCodeLiteral(sourceRecoveryCode(id)), id)
		}
		b.WriteString(" } }\n")
	}
	b.WriteString(" chain account {\n")
	if len(ids) > 0 {
		fmt.Fprintf(&b, " ct label & %s vmap @owners\n", dnatLabelBits(0, 31))
	}
	b.WriteString(" jump c_unassigned\n }\n")
	for _, hook := range []struct {
		Name, Hook string
		Priority   int
	}{{"forwarded", "postrouting", 110}, {"local", "input", 10}} {
		fmt.Fprintf(&b, " chain %s { type filter hook %s priority %d; policy accept;\n ct status snat jump account\n }\n", hook.Name, hook.Hook, hook.Priority)
	}
	b.WriteString("}\n")
	return b.String()
}

// The bounded read includes only our small telemetry table, never conntrack.
func sourceNFT(ctx context.Context, input string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(input)
	var out, stderr bytes.Buffer
	cmd.Stdout = &boundedSNATWriter{B: &out, Limit: 2 << 20}
	cmd.Stderr = &boundedSNATWriter{B: &stderr, Limit: 8192}
	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("SNAT traffic counters: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

type boundedSNATWriter struct {
	B     *bytes.Buffer
	Limit int
}

func (w *boundedSNATWriter) Write(p []byte) (int, error) {
	if len(p) > w.Limit-w.B.Len() {
		return 0, errors.New("telemetry output exceeds safe bound")
	}
	return w.B.Write(p)
}
func readSourceCounters(ctx context.Context) (map[string]sourceCounter, error) {
	raw, err := sourceNFT(ctx, "", "-j", "-a", "list", "counters", "table", "ip", sourceTrafficTable)
	if err != nil {
		return nil, err
	}
	var doc struct {
		NFTables []struct {
			Counter *struct {
				Name string `json:"name"`
				sourceCounter
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	result := map[string]sourceCounter{}
	for _, v := range doc.NFTables {
		if v.Counter != nil {
			result[v.Counter.Name] = v.Counter.sourceCounter
		}
	}
	return result, nil
}
func ensureSourceTraffic(ctx context.Context, c Config) error {
	raw, err := sourceNFT(ctx, "", "-j", "-t", "list", "table", "ip", sourceTrafficTable)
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
			return errors.New("cannot verify SNAT telemetry table ownership")
		}
		owned := false
		for _, v := range doc.NFTables {
			if v.Table != nil && v.Table.Comment == sourceTrafficOwner {
				owned = true
			}
		}
		if !owned {
			return errors.New("SNAT telemetry table belongs to another application")
		}
	}
	if !exists { // Distinguish missing table from permission/communication failures.
		tables, e := sourceNFT(ctx, "", "-j", "list", "tables")
		if e != nil {
			return e
		}
		if bytes.Contains(tables, []byte(`"`+sourceTrafficTable+`"`)) {
			return err
		}
	}
	script := sourceTrafficNFT(c)
	if exists {
		script = "delete table ip " + sourceTrafficTable + "\n" + script
	}
	if _, err = sourceNFT(ctx, script, "--check", "-f", "-"); err != nil {
		return err
	}
	_, err = sourceNFT(ctx, script, "-f", "-")
	return err
}
func (h *sourceTraffic) record(at time.Time, c Config, counters map[string]sourceCounter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	dt := at.Sub(h.At).Seconds()
	rows := []sourceTrafficRow{}
	observations := []InterfaceMetric{}
	add := func(id, name string, index int, disabled bool) sourceTrafficRow {
		a, b := counters[id+"_in"], counters[id+"_out"]
		row := sourceTrafficRow{ID: id, Name: name, Index: index, Disabled: disabled, InBytes: a.Bytes, OutBytes: b.Bytes, InPackets: a.Packets, OutPackets: b.Packets}
		x, ok := h.Previous[id+"_in"]
		y, ok2 := h.Previous[id+"_out"]
		if ok && ok2 && dt > 0 && dt <= 30 && a.Handle == x.Handle && b.Handle == y.Handle && a.Bytes >= x.Bytes && b.Bytes >= y.Bytes && a.Packets >= x.Packets && b.Packets >= y.Packets {
			row.Ready = true
			row.InMbps = float64(a.Bytes-x.Bytes) * 8 / dt / 1e6
			row.OutMbps = float64(b.Bytes-y.Bytes) * 8 / dt / 1e6
		}
		aLegacy, bLegacy := counters[id+"_legacy_in"], counters[id+"_legacy_out"]
		oldA, okA := h.Previous[id+"_legacy_in"]
		oldB, okB := h.Previous[id+"_legacy_out"]
		if row.Ready && okA && okB && aLegacy.Handle == oldA.Handle && bLegacy.Handle == oldB.Handle && aLegacy.Bytes >= oldA.Bytes && bLegacy.Bytes >= oldB.Bytes {
			row.RecoveredInMbps = float64(aLegacy.Bytes-oldA.Bytes) * 8 / dt / 1e6
			row.RecoveredOutMbps = float64(bLegacy.Bytes-oldB.Bytes) * 8 / dt / 1e6
		}
		observations = append(observations, InterfaceMetric{Name: id, Index: dnatCounterGeneration(a.Handle, b.Handle), RxBytes: a.Bytes, TxBytes: b.Bytes})
		return row
	}
	for i, r := range c.SourceNATRules {
		rows = append(rows, add(sourceNATSeriesID(r), r.Name, i, r.Disabled))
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
	h.Previous = map[string]sourceCounter{}
	for k, v := range counters {
		h.Previous[k] = v
	}
	h.RecoveredConnections = counters["recovery_connections"].Packets
	h.SampleSeconds = 0
	if !h.At.IsZero() && dt > 0 && dt <= 30 {
		h.SampleSeconds = dt
	}
	h.At = at
	h.Error = ""
}
func (s *Server) sampleSourceTraffic(ctx context.Context) {
	h := s.SourceTraffic
	if h == nil || !lockTelemetry(ctx, &s.Engine.mu) {
		return
	}
	defer s.Engine.mu.Unlock()
	c := s.Engine.Current
	if s.Engine.Pending != nil {
		c = s.Engine.Pending.Proposed
	}
	if c.NAT.FlowOffload {
		h.mu.Lock()
		h.Error = "Software flow offload bypasses Source NAT packet counters; disable flow offload for accurate live traffic and graphs."
		h.Revision = ""
		h.mu.Unlock()
		return
	}
	desiredRevision := sourceTrafficRevision(c)
	batch, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	h.mu.Lock()
	revision := h.Revision
	h.mu.Unlock()
	var err error
	if revision != desiredRevision {
		err = ensureSourceTraffic(batch, c)
		if err == nil {
			h.mu.Lock()
			h.Revision = desiredRevision
			h.Previous = map[string]sourceCounter{}
			h.History.mu.Lock()
			h.History.Previous = Metrics{}
			h.History.mu.Unlock()
			h.mu.Unlock()
		}
	}
	var counters map[string]sourceCounter
	if err == nil {
		counters, err = readSourceCounters(batch)
	}
	if err == nil {
		for _, id := range append(sourceTrafficIDs(c), "unassigned") {
			if _, ok := counters[id+"_in"]; !ok {
				err = errors.New("missing SNAT input counter")
			}
			if _, ok := counters[id+"_out"]; !ok {
				err = errors.New("missing SNAT reply counter")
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
func (s *Server) startSourceTraffic() {
	h := s.SourceTraffic
	if h == nil || h.History.ReadOnly {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.Cancel = cancel
	h.Done = make(chan struct{})
	go func() {
		defer close(h.Done)
		s.sampleSourceTraffic(ctx)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.sampleSourceTraffic(ctx)
			}
		}
	}()
}
func (h *sourceTraffic) close() {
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
func (s *Server) sourceTrafficAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/source-nat/traffic" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	h := s.SourceTraffic
	if h == nil {
		fail(w, 503, errors.New("Source NAT traffic monitor is starting"))
		return true
	}
	h.mu.Lock()
	rows := append([]sourceTrafficRow{}, h.Rows...)
	unassigned, at, collectionError := h.Unassigned, h.At, h.Error
	recovered, sampleSeconds := h.RecoveredConnections, h.SampleSeconds
	h.mu.Unlock()
	id := r.URL.Query().Get("rule")
	valid := id == "" || id == "unassigned"
	for _, row := range rows {
		valid = valid || row.ID == id
	}
	if !valid {
		fail(w, 404, errors.New("select a current Source NAT rule"))
		return true
	}
	if !at.IsZero() && time.Since(at) > 20*time.Second && collectionError == "" {
		collectionError = "Source NAT traffic samples are stale"
	}
	history := h.History.view(id, time.Now()).(map[string]any)
	reply(w, map[string]any{"rules": rows, "unassigned": unassigned, "at": smartTrafficUnix(at), "sampleSeconds": sampleSeconds, "recoveredConnections": recovered, "recoveryMode": "first compatible current rule; original-direction packet required", "collectionError": collectionError, "storageError": history["storageError"], "graphs": history["graphs"], "firstSeen": history["firstSeen"], "now": history["now"]})
	return true
}
func sourceTrafficPath(dir string) string {
	return filepath.Join(dir, "source-nat-history.json")
}

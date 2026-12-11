package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const firewallDNSInterval = 5 * time.Minute

type firewallDNSRecord struct {
	Addresses   []string  `json:"addresses"`
	LastAttempt time.Time `json:"lastAttempt"`
	LastSuccess time.Time `json:"lastSuccess"`
	Error       string    `json:"error,omitempty"`
}
type firewallDNSManager struct {
	mu           sync.Mutex
	job          sync.Mutex
	resolveGate  chan struct{}
	server       *Server
	path         string
	records      map[string]firewallDNSRecord
	storageError string
	running      bool
	lastRefresh  time.Time
	lastError    string
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	lookup       func(context.Context, string) ([]string, error)
	apply        func(context.Context, string) error
}

func newFirewallDNSManager(s *Server) *firewallDNSManager {
	ctx, cancel := context.WithCancel(context.Background())
	m := &firewallDNSManager{server: s, path: filepath.Join(s.Engine.Dir, "firewall-dns-status.json"), records: map[string]firewallDNSRecord{}, ctx: ctx, cancel: cancel}
	m.lookup = func(ctx context.Context, name string) ([]string, error) {
		values, err := net.DefaultResolver.LookupIP(ctx, "ip4", name)
		if err != nil {
			return nil, err
		}
		rows := []string{}
		seen := map[string]bool{}
		for _, ip := range values {
			a, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			text := a.Unmap().String() + "/32"
			if validFirewallDNSPrefix(text) && !seen[text] {
				rows = append(rows, text)
				seen[text] = true
			}
		}
		sort.Strings(rows)
		if len(rows) == 0 || len(rows) > 64 {
			return nil, errors.New("DNS must return 1–64 unicast IPv4 addresses")
		}
		return rows, nil
	}
	m.apply = func(ctx context.Context, wire string) error {
		cmd := exec.CommandContext(ctx, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(wire)
		var out bytes.Buffer
		cmd.Stderr = &boundedSNATWriter{B: &out, Limit: 8192}
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("DNS set update failed: %w: %.500s", err, out.String())
		}
		return nil
	}
	if f, err := os.Open(m.path); err == nil {
		var saved map[string]firewallDNSRecord
		err = json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&saved)
		f.Close()
		if err != nil || len(saved) > 512 {
			m.storageError = "Saved DNS status is invalid; automatic refresh is paused"
		} else {
			m.records = saved
			if m.records == nil {
				m.records = map[string]firewallDNSRecord{}
			}
		}
	} else if !os.IsNotExist(err) {
		m.storageError = "Saved DNS status could not be read; automatic refresh is paused"
	}
	if !s.Demo {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.refresh(false)
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					m.refresh(false)
				}
			}
		}()
	}
	return m
}
func (m *firewallDNSManager) close() { m.cancel(); m.wg.Wait() }
func (m *firewallDNSManager) resolve(ctx context.Context, names []string, force bool) (map[string]firewallDNSRecord, error) {
	m.mu.Lock()
	if m.resolveGate == nil {
		m.resolveGate = make(chan struct{}, 1)
	}
	gate := m.resolveGate
	m.mu.Unlock()
	select {
	case gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-gate }()
	if len(names) > 128 {
		return nil, errors.New("resolve at most 128 hostnames")
	}
	unique := map[string]bool{}
	normalized := []string{}
	for _, name := range names {
		host, err := canonicalFirewallHostname(name)
		if err != nil {
			return nil, err
		}
		if !unique[host] {
			unique[host] = true
			normalized = append(normalized, host)
		}
	}
	sort.Strings(normalized)
	results := map[string]firewallDNSRecord{}
	var resultMu sync.Mutex
	var workers sync.WaitGroup
	limit := make(chan struct{}, 8)
	for _, name := range normalized {
		workers.Add(1)
		go func(name string) {
			defer workers.Done()
			select {
			case limit <- struct{}{}:
			case <-ctx.Done():
				resultMu.Lock()
				results[name] = firewallDNSRecord{Error: "DNS lookup cancelled"}
				resultMu.Unlock()
				return
			}
			defer func() { <-limit }()
			m.mu.Lock()
			old := m.records[name]
			m.mu.Unlock()
			if !force && !old.LastAttempt.IsZero() && time.Since(old.LastAttempt) < firewallDNSInterval {
				resultMu.Lock()
				results[name] = old
				resultMu.Unlock()
				return
			}
			record := old
			record.LastAttempt = time.Now().UTC()
			query, cancel := context.WithTimeout(ctx, 3*time.Second)
			rows, err := m.lookup(query, name)
			cancel()
			if err != nil {
				record.Error = "DNS lookup failed; keeping last successful addresses"
			} else {
				record.Addresses = rows
				record.LastSuccess = time.Now().UTC()
				record.Error = ""
			}
			resultMu.Lock()
			results[name] = record
			resultMu.Unlock()
		}(name)
	}
	workers.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, record := range results {
		m.records[name] = record
	}
	if len(m.records) > 512 {
		keys := []string{}
		for name := range m.records {
			if !unique[name] {
				keys = append(keys, name)
			}
		}
		sort.Slice(keys, func(i, j int) bool { return m.records[keys[i]].LastAttempt.Before(m.records[keys[j]].LastAttempt) })
		for _, name := range keys {
			if len(m.records) <= 512 {
				break
			}
			delete(m.records, name)
		}
	}
	if !m.server.Demo {
		if err := saveTelemetryJSON(m.path, m.records); err != nil {
			m.storageError = "DNS status could not be saved; refresh is paused"
			return nil, errors.New(m.storageError)
		}
		m.storageError = ""
	}
	return results, nil
}
func copyFirewallRules(rows []FirewallRule) []FirewallRule {
	raw, _ := json.Marshal(rows)
	var result []FirewallRule
	json.Unmarshal(raw, &result)
	return result
}

// Updates only owned set elements and the corresponding saved DNS snapshots.
// Main NAT/routing, QUIC learned sets and firewall counters are never rebuilt.
func (m *firewallDNSManager) commit(ctx context.Context, original []FirewallRule, records map[string]firewallDNSRecord) error {
	e := m.server.Engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.Pending != nil {
		return errors.New("DNS refresh deferred until pending network changes are finished")
	}
	if !same(e.Current.FirewallRules, original) {
		return errors.New("firewall settings changed during DNS lookup; retry on the next refresh")
	}
	next := e.Current
	next.FirewallRules = copyFirewallRules(original)
	for i := range next.FirewallRules {
		r := &next.FirewallRules[i]
		if r.Disabled {
			continue
		}
		if r.DNSAddresses == nil {
			r.DNSAddresses = map[string][]string{}
		}
		for _, names := range r.Domains {
			for _, name := range names {
				if record, ok := records[name]; ok && record.Error == "" && len(record.Addresses) > 0 {
					r.DNSAddresses[name] = append([]string{}, record.Addresses...)
				}
			}
		}
		if len(r.DNSAddresses) == 0 {
			r.DNSAddresses = nil
		}
	}
	if same(next.FirewallRules, original) {
		return nil
	}
	if err := validateFirewall(next); err != nil {
		return err
	}
	wire := firewallDNSSetUpdate(e.Current, next)
	if len(wire) > 1<<20 {
		return errors.New("DNS update exceeds the safe transaction size")
	}
	if wire != "" {
		exists, err := e.guardTableExists()
		if err != nil {
			return err
		}
		if !exists {
			return errors.New("DNS firewall sets are not installed; apply firewall settings first")
		}
		if err := m.apply(ctx, wire); err != nil {
			return err
		}
	}
	if err := e.save("config.json", next); err != nil {
		if wire != "" {
			rollback, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if undoErr := m.apply(rollback, firewallDNSSetUpdate(next, e.Current)); undoErr != nil {
				return fmt.Errorf("DNS settings save and set rollback failed: %v / %v", err, undoErr)
			}
		}
		return err
	}
	e.Current = next
	return nil
}
func (m *firewallDNSManager) refresh(force bool) {
	if !m.job.TryLock() {
		return
	}
	defer m.job.Unlock()
	m.mu.Lock()
	if m.storageError != "" {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	e := m.server.Engine
	e.mu.Lock()
	if e.Pending != nil {
		e.mu.Unlock()
		return
	}
	rules := copyFirewallRules(e.Current.FirewallRules)
	e.mu.Unlock()
	names := firewallDomainNames(rules, true)
	if len(names) == 0 {
		return
	}
	m.mu.Lock()
	m.running = true
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(m.ctx, 20*time.Second)
	defer cancel()
	records, err := m.resolve(ctx, names, force)
	if err == nil {
		err = m.commit(ctx, rules, records)
	}
	m.mu.Lock()
	m.running = false
	m.lastRefresh = time.Now().UTC()
	m.lastError = ""
	if err != nil {
		m.lastError = err.Error()
	}
	m.mu.Unlock()
}
func (m *firewallDNSManager) view() map[string]any {
	e := m.server.Engine
	e.mu.Lock()
	rules := copyFirewallRules(e.Current.FirewallRules)
	e.mu.Unlock()
	names := firewallDomainNames(rules, false)
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := []map[string]any{}
	for _, name := range names {
		active := []string{}
		for _, r := range rules {
			active = append(active, r.DNSAddresses[name]...)
		}
		active = mergeAddressSubnets(active, nil)
		record := m.records[name]
		rows = append(rows, map[string]any{"hostname": name, "addresses": active, "lastAttempt": record.LastAttempt, "lastSuccess": record.LastSuccess, "error": record.Error})
	}
	return map[string]any{"records": rows, "intervalSeconds": int(firewallDNSInterval.Seconds()), "running": m.running, "lastRefresh": m.lastRefresh, "error": m.lastError, "storageError": m.storageError}
}
func (s *Server) firewallDNSAPI(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/firewall/dns") {
		return false
	}
	if s.FirewallDNS == nil {
		fail(w, 503, errors.New("DNS manager is starting"))
		return true
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/firewall/dns":
		reply(w, s.FirewallDNS.view())
	case r.Method == "POST" && r.URL.Path == "/api/firewall/dns/resolve":
		if s.Demo {
			fail(w, 403, errors.New("read-only preview"))
			return true
		}
		var body struct {
			Hostnames []string `json:"hostnames"`
		}
		if err := decode(w, r, &body); err != nil {
			fail(w, 400, err)
			return true
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		records, err := s.FirewallDNS.resolve(ctx, body.Hostnames, false)
		if err != nil {
			fail(w, 400, err)
		} else {
			reply(w, map[string]any{"records": records})
		}
	case r.Method == "POST" && r.URL.Path == "/api/firewall/dns/refresh":
		if s.Demo {
			fail(w, 403, errors.New("read-only preview"))
			return true
		}
		s.FirewallDNS.refresh(true)
		reply(w, s.FirewallDNS.view())
	default:
		fail(w, 405, errors.New("use DNS status, resolve, or refresh"))
	}
	return true
}

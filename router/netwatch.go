package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type netwatchConfig struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Target        string `json:"target"`
	Interface     string `json:"interface"`
	Interval      int    `json:"interval"`
	Timeout       int    `json:"timeout"`
	Failures      int    `json:"failures"`
	Recoveries    int    `json:"recoveries"`
	ScriptTimeout int    `json:"scriptTimeout"`
	UpScript      string `json:"upScript"`
	DownScript    string `json:"downScript"`
	Disabled      bool   `json:"disabled"`
	RunInitial    bool   `json:"runInitial"`
}
type netwatchEvent struct {
	At       time.Time `json:"at"`
	State    string    `json:"state"`
	Initial  bool      `json:"initial"`
	Script   string    `json:"script"`
	ExitCode int       `json:"exitCode"`
	Output   string    `json:"output"`
}
type netwatchStatus struct {
	State         string          `json:"state"`
	LastProbe     time.Time       `json:"lastProbe"`
	LastChange    time.Time       `json:"lastChange"`
	RTT           float64         `json:"rtt"`
	ProbeError    string          `json:"probeError"`
	RunningScript bool            `json:"runningScript"`
	Good          int             `json:"good"`
	Bad           int             `json:"bad"`
	Events        []netwatchEvent `json:"events"`
}
type netwatchTracker struct {
	State     string
	Good, Bad int
}

func (t *netwatchTracker) observe(up bool, c netwatchConfig) (state string, initial bool, changed bool) {
	if up {
		t.Good++
		t.Bad = 0
		if t.Good < c.Recoveries {
			return
		}
	} else {
		t.Bad++
		t.Good = 0
		if t.Bad < c.Failures {
			return
		}
	}
	next := "down"
	if up {
		next = "up"
	}
	if next == t.State {
		return
	}
	initial = t.State == ""
	t.State = next
	changed = true
	if !initial || c.RunInitial {
		state = next
	}
	return
}

type netwatchWorker struct {
	Config  netwatchConfig
	Cancel  context.CancelFunc
	Status  netwatchStatus
	Tracker netwatchTracker
}
type netwatchManager struct {
	installStartup map[string]string
	mu             sync.Mutex
	Path           string
	ReadOnly       bool
	Configs        []netwatchConfig
	Workers        map[string]*netwatchWorker
	StorageError   string
	closed         bool
	wg             sync.WaitGroup
	slots          chan struct{}
	scriptSlots    chan struct{}
	probe          func(context.Context, netwatchConfig) (bool, float64, string)
	script         func(context.Context, netwatchConfig, string) (int, string)
}

func validateNetwatch(rows []netwatchConfig) error {
	if len(rows) > 32 {
		return errors.New("at most 32 Netwatch monitors")
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, c := range rows {
		if len(c.ID) < 1 || len(c.ID) > 48 || strings.IndexFunc(c.ID, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
		}) >= 0 || ids[c.ID] {
			return errors.New("monitor IDs must be unique")
		}
		ids[c.ID] = true
		if strings.TrimSpace(c.Name) != c.Name || c.Name == "" || !validVLANLabel(c.Name) || names[c.Name] {
			return errors.New("monitor names must be unique and single-line")
		}
		names[c.Name] = true
		if _, err := netip.ParseAddr(c.Target); err != nil && !hostnamePattern.MatchString(c.Target) {
			return errors.New("target must be an IP address or hostname")
		}
		if c.Interface != "" && c.Interface != "lo" && !validIface(c.Interface) {
			return errors.New("invalid Netwatch source interface")
		}
		if c.Interval < 1 || c.Interval > 3600 || c.Timeout < 1 || c.Timeout > 10 || c.Timeout > c.Interval || c.Failures < 1 || c.Failures > 20 || c.Recoveries < 1 || c.Recoveries > 20 || c.ScriptTimeout < 1 || c.ScriptTimeout > 120 {
			return errors.New("interval 1-3600s, probe timeout 1-10s no greater than interval, thresholds 1-20 and script timeout 1-120s required")
		}
		if len(c.UpScript) > 8192 || len(c.DownScript) > 8192 || strings.ContainsRune(c.UpScript, 0) || strings.ContainsRune(c.DownScript, 0) {
			return errors.New("scripts must be at most 8192 bytes without NUL characters")
		}
	}
	return nil
}
func newNetwatchManager(path string, readOnly bool) *netwatchManager {
	m := &netwatchManager{Path: path, ReadOnly: readOnly, Configs: []netwatchConfig{}, Workers: map[string]*netwatchWorker{}, slots: make(chan struct{}, 4), scriptSlots: make(chan struct{}, 4), probe: probeNetwatch, script: runNetwatchScript}
	f, err := os.Open(path)
	if err == nil {
		var rows []netwatchConfig
		err = json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&rows)
		f.Close()
		if err == nil {
			err = validateNetwatch(rows)
		}
		if err == nil {
			m.Configs = rows
		} else {
			m.StorageError = "Netwatch configuration could not be loaded; existing file preserved. Monitors are stopped."
		}
	} else if !os.IsNotExist(err) {
		m.StorageError = "Netwatch configuration could not be read; monitors are stopped."
	}
	if !readOnly && m.StorageError == "" {
		if resumePath := os.Getenv("NATDECK_NETWATCH_RESUME"); resumePath != "" {
			var resumeErr error
			m.installStartup, resumeErr = readNetwatchResume(resumePath, m.Configs)
			if resumeErr != nil {
				m.StorageError = "Installation Netwatch state cannot be resumed; monitors are paused."
				return m
			}
		}
		m.reconcileLocked()
	}
	return m
}
func (m *netwatchManager) reconcileLocked() {
	desired := map[string]netwatchConfig{}
	for _, c := range m.Configs {
		desired[c.ID] = c
	}
	for id, w := range m.Workers {
		c, ok := desired[id]
		if !ok || !reflect.DeepEqual(c, w.Config) {
			w.Cancel()
			delete(m.Workers, id)
		}
	}
	for _, c := range m.Configs {
		if _, ok := m.Workers[c.ID]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		w := &netwatchWorker{Config: c, Cancel: cancel, Status: netwatchStatus{State: "unknown", Events: []netwatchEvent{}}}
		if state := m.installStartup[c.ID]; state != "" && !c.Disabled {
			w.Tracker.State = state
			w.Status.State = state
		}
		m.Workers[c.ID] = w
		delete(m.installStartup, c.ID)
		if c.Disabled {
			w.Status.State = "disabled"
			continue
		}
		m.wg.Add(1)
		go func() { defer m.wg.Done(); m.loop(ctx, w) }()
	}
}
func (m *netwatchManager) replace(rows []netwatchConfig) error {
	if err := validateNetwatch(rows); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ReadOnly {
		return errors.New("read-only preview cannot save or run Netwatch")
	}
	if m.closed {
		return errors.New("Netwatch is stopping")
	}
	if m.StorageError != "" {
		return errors.New(m.StorageError)
	}
	if err := saveTelemetryJSON(m.Path, rows); err != nil {
		return errors.New("Netwatch settings could not be saved")
	}
	m.Configs = append([]netwatchConfig{}, rows...)
	m.reconcileLocked()
	return nil
}

type netwatchTransition struct {
	State   string
	Initial bool
}

func (m *netwatchManager) loop(ctx context.Context, w *netwatchWorker) {
	// Probe cadence is independent of script duration. Actions are serialized;
	// while one runs, retain only the latest confirmed transition.
	events := make(chan netwatchTransition, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case event := <-events:
				if ctx.Err() != nil {
					return
				}
				m.executeTransition(ctx, w, event)
			}
		}
	}()
	defer func() { <-done }()
	next := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case m.slots <- struct{}{}:
		}
		event := m.observe(ctx, w)
		<-m.slots
		if event.State != "" {
			select {
			case events <- event:
			default:
				select {
				case <-events:
				default:
				}
				select {
				case events <- event:
				case <-ctx.Done():
					return
				}
			}
		}
		next = next.Add(time.Duration(w.Config.Interval) * time.Second)
		delay := time.Until(next)
		if delay < 0 {
			next = time.Now()
			delay = 0
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func (m *netwatchManager) tick(ctx context.Context, w *netwatchWorker) {
	event := m.observe(ctx, w)
	if event.State != "" {
		m.executeTransition(ctx, w, event)
	}
}
func (m *netwatchManager) observe(ctx context.Context, w *netwatchWorker) netwatchTransition {
	up, rtt, probeErr := m.probe(ctx, w.Config)
	if ctx.Err() != nil {
		return netwatchTransition{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Workers[w.Config.ID] != w || m.closed {
		return netwatchTransition{}
	}
	event, initial, changed := w.Tracker.observe(up, w.Config)
	w.Status.Good = w.Tracker.Good
	w.Status.Bad = w.Tracker.Bad
	w.Status.LastProbe = time.Now()
	w.Status.RTT = rtt
	w.Status.ProbeError = probeErr
	if changed {
		w.Status.State = w.Tracker.State
		w.Status.LastChange = time.Now()
	}
	return netwatchTransition{event, initial}
}
func (m *netwatchManager) executeTransition(ctx context.Context, w *netwatchWorker, event netwatchTransition) {
	select {
	case <-ctx.Done():
		return
	case m.scriptSlots <- struct{}{}:
	}
	defer func() { <-m.scriptSlots }()
	m.mu.Lock()
	if ctx.Err() != nil || m.Workers[w.Config.ID] != w || m.closed {
		m.mu.Unlock()
		return
	}
	w.Status.RunningScript = true
	m.mu.Unlock()
	code, output := m.script(ctx, w.Config, event.State)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Workers[w.Config.ID] != w {
		return
	}
	w.Status.RunningScript = false
	e := netwatchEvent{At: time.Now(), State: event.State, Initial: event.Initial, Script: event.State, ExitCode: code, Output: output}
	w.Status.Events = append([]netwatchEvent{e}, w.Status.Events...)
	if len(w.Status.Events) > 20 {
		w.Status.Events = w.Status.Events[:20]
	}
}
func probeNetwatch(parent context.Context, c netwatchConfig) (bool, float64, string) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(c.Timeout)*time.Second+250*time.Millisecond)
	defer cancel()
	args := []string{"-n", "-c", "1", "-W", strconv.Itoa(c.Timeout), "-w", strconv.Itoa(c.Timeout)}
	if c.Interface != "" {
		args = append(args, "-I", c.Interface)
	}
	args = append(args, "--", c.Target)
	command := exec.CommandContext(ctx, "ping", args...)
	command.Env = append(os.Environ(), "LC_ALL=C")
	out := &limitedOutput{limit: 2048}
	command.Stdout = out
	command.Stderr = out
	err := command.Run()
	if err != nil {
		message := strings.TrimSpace(out.String())
		if message == "" {
			message = "No ICMP reply or ping unavailable"
		}
		return false, 0, message
	}
	rtt := 0.0
	text := out.String()
	if i := strings.Index(text, "time="); i >= 0 {
		fields := strings.Fields(text[i+5:])
		if len(fields) > 0 {
			rtt, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
	return true, rtt, ""
}
func runNetwatchScript(parent context.Context, c netwatchConfig, state string) (int, string) {
	script := c.UpScript
	if state == "down" {
		script = c.DownScript
	}
	if strings.TrimSpace(script) == "" {
		return 0, "No script configured."
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(c.ScriptTimeout)*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
	}
	command.WaitDelay = 500 * time.Millisecond
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "NATDECK_PASSWORD=") && !strings.HasPrefix(v, "NATDECK_TOKEN=") {
			command.Env = append(command.Env, v)
		}
	}
	command.Env = append(command.Env, "LC_ALL=C", "NETWATCH_STATE="+state, "NETWATCH_NAME="+c.Name, "NETWATCH_TARGET="+c.Target, "NETWATCH_INTERFACE="+c.Interface)
	out := &limitedOutput{limit: 4096}
	command.Stdout = out
	command.Stderr = out
	err := command.Run()
	if ctx.Err() != nil {
		return 124, "Script stopped (timeout, disabled monitor, or service shutdown).\n" + out.String()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), out.String()
		}
		return 127, "Script could not start."
	}
	return 0, out.String()
}
func (m *netwatchManager) view() any {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := []map[string]any{}
	for _, c := range m.Configs {
		status := netwatchStatus{State: "unknown", Events: []netwatchEvent{}}
		if c.Disabled {
			status.State = "disabled"
		}
		if w := m.Workers[c.ID]; w != nil {
			status = w.Status
			status.Events = append([]netwatchEvent{}, w.Status.Events...)
		}
		rows = append(rows, map[string]any{"config": c, "status": status})
	}
	return map[string]any{"monitors": rows, "readOnly": m.ReadOnly, "storageError": m.StorageError}
}
func (m *netwatchManager) close() {
	m.mu.Lock()
	m.closed = true
	for _, w := range m.Workers {
		w.Cancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
}
func (s *Server) netwatchAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/tools/netwatch" {
		return false
	}
	if s.Netwatch == nil {
		fail(w, 503, errors.New("Netwatch is starting"))
		return true
	}
	switch r.Method {
	case "GET":
		reply(w, s.Netwatch.view())
	case "POST":
		var b struct {
			Monitors []netwatchConfig `json:"monitors"`
		}
		if err := decode(w, r, &b); err != nil {
			fail(w, 400, errors.New("invalid Netwatch settings"))
			return true
		}
		if s.Demo {
			fail(w, 403, errors.New("read-only preview cannot save or run Netwatch"))
			return true
		}
		if err := s.Netwatch.replace(b.Monitors); err != nil {
			fail(w, 400, err)
			return true
		}
		reply(w, s.Netwatch.view())
	default:
		fail(w, 405, errors.New("use GET or POST"))
	}
	return true
}

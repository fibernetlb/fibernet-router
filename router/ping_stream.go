package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"time"
)

type pingStreamRequest struct {
	Target     string `json:"target"`
	Interface  string `json:"interface"`
	IntervalMS int    `json:"intervalMs"`
}

func validatePingStream(r pingStreamRequest) error {
	if err := validatePing(pingRequest{Target: r.Target, Interface: r.Interface, Count: 1}); err != nil {
		return err
	}
	if r.IntervalMS < 100 || r.IntervalMS > 60000 {
		return errors.New("ping interval must be 100–60000 milliseconds")
	}
	return nil
}

func pingStreamArgs(r pingStreamRequest, target string) []string {
	args := []string{"-n", "-D", "-O", "-i", strconv.FormatFloat(float64(r.IntervalMS)/1000, 'f', 3, 64), "-W", "1"}
	if r.Interface != "" {
		args = append(args, "-I", r.Interface)
	}
	return append(args, "--", target)
}

// The browser owns the request lifetime: Stop, leaving the tool, or closing
// the browser cancels the process. No detached jobs or network changes.
func (s *Server) pingStreamAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/tools/ping/stream" {
		return false
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		fail(w, 405, errors.New("use POST"))
		return true
	}
	var req pingStreamRequest
	if err := decode(w, r, &req); err != nil {
		fail(w, 400, err)
		return true
	}
	if err := validatePingStream(req); err != nil {
		fail(w, 400, err)
		return true
	}
	if !s.Diagnostics.ping.TryLock() {
		fail(w, 429, errors.New("another ping is running; stop it before starting a new ping"))
		return true
	}
	defer s.Diagnostics.ping.Unlock()
	if req.Interface != "" {
		if _, err := net.InterfaceByName(req.Interface); err != nil {
			fail(w, 400, errors.New("source interface does not exist"))
			return true
		}
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	target := req.Target
	if _, err := netip.ParseAddr(target); err != nil {
		dnsCtx, dnsCancel := context.WithTimeout(ctx, 2*time.Second)
		addresses, err := net.DefaultResolver.LookupIPAddr(dnsCtx, target)
		dnsCancel()
		if err != nil || len(addresses) == 0 {
			fail(w, 400, errors.New("hostname resolution failed"))
			return true
		}
		target = addresses[0].String()
	}
	if _, ok := w.(http.Flusher); !ok {
		fail(w, 500, errors.New("streaming response unavailable"))
		return true
	}
	command := exec.CommandContext(ctx, "ping", pingStreamArgs(req, target)...)
	command.Env = append(os.Environ(), "LC_ALL=C")
	command.WaitDelay = 2 * time.Second
	pipe, err := command.StdoutPipe()
	if err != nil {
		fail(w, 500, errors.New("ping output could not be opened"))
		return true
	}
	command.Stderr = command.Stdout
	started := time.Now()
	if err := command.Start(); err != nil {
		_ = pipe.Close()
		fail(w, 400, errors.New("ping could not start; check that iputils-ping is installed"))
		return true
	}
	lines := make(chan string, 32)
	scanDone := make(chan struct{})
	scanErr := make(chan error, 1)
	go func() {
		defer close(scanDone)
		defer close(lines)
		scanner := bufio.NewScanner(pipe)
		scanner.Buffer(make([]byte, 4096), 8192)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-ctx.Done():
				return
			}
		}
		scanErr <- scanner.Err()
	}()
	waited := false
	defer func() {
		cancel()
		_ = pipe.Close()
		if !waited {
			_ = command.Wait()
		}
		<-scanDone
	}()
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	control := http.NewResponseController(w)
	defer control.SetWriteDeadline(time.Time{})
	encoder := json.NewEncoder(w)
	emit := func(event any) error {
		// Renew only this response's deadline; the server's other request timeouts
		// remain unchanged. Heartbeats also detect abandoned idle connections.
		if err := control.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		if err := encoder.Encode(event); err != nil {
			return err
		}
		return control.Flush()
	}
	if emit(map[string]any{"event": "start", "resolvedTarget": target, "intervalMs": req.IntervalMS}) != nil {
		return true
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return true
		case <-ticker.C:
			if emit(map[string]any{"event": "heartbeat"}) != nil {
				return true
			}
		case line, ok := <-lines:
			if !ok {
				var message string
				select {
				case err := <-scanErr:
					if err != nil {
						message = "ping output could not be read"
						cancel()
					}
				default:
				}
				err := command.Wait()
				waited = true
				exit := 0
				if err != nil {
					exit = 1
					var e *exec.ExitError
					if errors.As(err, &e) {
						exit = e.ExitCode()
					}
				}
				if message != "" {
					exit = 1
				}
				_ = emit(map[string]any{"event": "end", "success": exit == 0, "exitCode": exit, "durationMs": time.Since(started).Milliseconds(), "error": message})
				return true
			}
			if emit(map[string]any{"event": "line", "output": line}) != nil {
				return true
			}
		}
	}
}

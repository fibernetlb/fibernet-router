package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"time"
)

func bgpContext(vrf string) (string, error) {
	if vrf == "" || vrf == "default" {
		return "default", nil
	}
	if vrf == "all" || !validIface(vrf) {
		return "", errors.New("select one valid VRF")
	}
	return vrf, nil
}

func (s *Server) bgpRoutesAPI(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == "/api/bgp/passwords" {
		if r.Method != "POST" {
			fail(w, 405, errors.New("use POST to reveal passwords"))
			return true
		}
		var body struct{}
		if err := decode(w, r, &body); err != nil {
			fail(w, 400, err)
			return true
		}
		s.Engine.mu.Lock()
		c := s.Engine.Current
		if s.Engine.Pending != nil {
			c = s.Engine.Pending.Proposed
		}
		rows := make([]map[string]string, 0, len(c.BGP.Neighbors))
		for _, n := range c.BGP.Neighbors {
			rows = append(rows, map[string]string{"name": n.Name, "instance": n.Instance, "address": n.Address, "password": n.Password})
		}
		s.Engine.mu.Unlock()
		reply(w, rows)
		return true
	}
	if r.URL.Path != "/api/bgp/routes" && r.URL.Path != "/api/bgp/route" {
		return false
	}
	if r.Method != "GET" {
		fail(w, 405, errors.New("use GET"))
		return true
	}
	vrf, err := bgpContext(r.URL.Query().Get("vrf"))
	if err != nil {
		fail(w, 400, err)
		return true
	}
	p := r.URL.Query().Get("prefix")
	if p == "" && r.URL.Path == "/api/bgp/routes" {
		p = "0.0.0.0/0"
	}
	if !prefix(p, false) {
		fail(w, 400, errors.New("enter an exact canonical IPv4 prefix"))
		return true
	}
	if !s.Diagnostics.routes.TryLock() {
		fail(w, 429, errors.New("another route lookup is running; retry shortly"))
		return true
	}
	defer s.Diagnostics.routes.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	if r.URL.Path == "/api/bgp/route" {
		command := "show bgp "
		if vrf != "default" {
			command += "vrf " + vrf + " "
		}
		command += "ipv4 unicast " + p + " json"
		process := exec.CommandContext(ctx, "vtysh", "-c", command)
		out := &limitedOutput{limit: 2 << 20}
		process.Stdout = out
		process.Stderr = &limitedOutput{limit: 4096}
		if err := process.Run(); err != nil || !json.Valid(out.Bytes()) {
			fail(w, 400, errors.New("BGP path lookup unavailable for this prefix or VRF"))
			return true
		}
		reply(w, map[string]any{"vrf": vrf, "prefix": p, "detail": json.RawMessage(out.Bytes()), "at": time.Now().UTC().Format(time.RFC3339)})
		return true
	}
	limit := 200
	if text := r.URL.Query().Get("limit"); text != "" {
		limit, err = strconv.Atoi(text)
		if err != nil || limit < 1 || limit > 1000 {
			fail(w, 400, errors.New("route limit must be 1–1000"))
			return true
		}
	}
	args := []string{"-j", "-4", "route", "show"}
	if vrf != "default" {
		args = append(args, "vrf", vrf)
	}
	args = append(args, "proto", "bgp", "root", p)
	process := exec.CommandContext(ctx, "ip", args...)
	process.Stderr = &limitedOutput{limit: 4096}
	stdout, err := process.StdoutPipe()
	if err != nil {
		fail(w, 500, errors.New("route reader unavailable"))
		return true
	}
	if err = process.Start(); err != nil {
		fail(w, 500, errors.New("iproute2 unavailable"))
		return true
	}
	rows, more, readErr := readInstalledBGPRoutes(io.LimitReader(stdout, 8<<20), limit)
	if more || readErr != nil {
		_ = process.Process.Kill()
	}
	waitErr := process.Wait()
	if readErr != nil || (!more && waitErr != nil) {
		fail(w, 400, errors.New("installed BGP routes unavailable for this VRF"))
		return true
	}
	reply(w, map[string]any{"vrf": vrf, "prefix": p, "routes": rows, "more": more, "limit": limit, "at": time.Now().UTC().Format(time.RFC3339)})
	return true
}

// Read a bounded number of kernel route records and stop the producer early.
func readInstalledBGPRoutes(r io.Reader, limit int) ([]map[string]any, bool, error) {
	rows := []map[string]any{}
	decoder := json.NewDecoder(r)
	token, err := decoder.Token()
	if err != nil || token != json.Delim('[') {
		return nil, false, errors.New("invalid route response")
	}
	for decoder.More() {
		var row map[string]any
		if err := decoder.Decode(&row); err != nil {
			return nil, false, err
		}
		if len(rows) == limit {
			return rows, true, nil
		}
		dst, _ := row["dst"].(string)
		if dst == "" || dst == "default" {
			row["dst"] = "0.0.0.0/0"
		} else if ip, err := netip.ParseAddr(dst); err == nil && ip.Is4() {
			row["dst"] = ip.String() + "/32"
		}
		rows = append(rows, row)
	}
	_, err = decoder.Token()
	return rows, false, err
}

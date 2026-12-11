package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type diagnosticLocks struct {
	ping   sync.Mutex
	torch  sync.Mutex
	bgp    sync.Mutex
	routes sync.Mutex
}
type pingRequest struct {
	Target    string `json:"target"`
	Interface string `json:"interface"`
	Count     int    `json:"count"`
}
type torchRequest struct {
	Scope                        *torchScopeRequest `json:"scope,omitempty"`
	scopeFilter                  *torchCaptureScope
	MikroTik                     bool     `json:"mikrotik"`
	SourceAddress                string   `json:"sourceAddress,omitempty"`
	DestinationAddress           string   `json:"destinationAddress,omitempty"`
	SourceAddress6               string   `json:"sourceAddress6,omitempty"`
	DestinationAddress6          string   `json:"destinationAddress6,omitempty"`
	MACProtocol                  string   `json:"macProtocol,omitempty"`
	MACAddress                   string   `json:"macAddress,omitempty"`
	Ports                        string   `json:"ports,omitempty"`
	SourcePorts                  string   `json:"sourcePorts,omitempty"`
	DestinationPorts             string   `json:"destinationPorts,omitempty"`
	VLANID                       *int     `json:"vlanID,omitempty"`
	DSCP                         *int     `json:"dscp,omitempty"`
	Direction                    string   `json:"direction,omitempty"`
	Collect                      []string `json:"collect,omitempty"`
	SampleSeconds                int      `json:"sampleSeconds,omitempty"`
	MaxRows                      int      `json:"maxRows,omitempty"`
	resolvedSources              []string
	resolvedDestinations         []string
	sourcePrefixes               []netip.Prefix
	destinationPrefixes          []netip.Prefix
	anyPrefixes                  []netip.Prefix
	anyPorts, srcPorts, dstPorts []torchPortRange
	ipProtocol                   int
	collectMask                  uint16
	canonicalMAC                 string

	IncludeNAT       bool              `json:"includeNAT"`
	CaptureAddresses []string          `json:"-"`
	NATMappings      []torchNATMapping `json:"-"`
	SharedPublicIP   bool              `json:"-"`
	InterfaceRole    string            `json:"-"`
	Interface        string            `json:"interface"`
	Address          string            `json:"address"`
	Protocol         string            `json:"protocol"`
	Port             int               `json:"port"`
}
type torchFlow struct {
	ID              string  `json:"id,omitempty"`
	MACProtocol     string  `json:"macProtocol,omitempty"`
	VLANID          *uint16 `json:"vlanID,omitempty"`
	DSCP            *uint8  `json:"dscp,omitempty"`
	RxPackets       uint64  `json:"rxPackets"`
	TxPackets       uint64  `json:"txPackets"`
	RxPPS           float64 `json:"rxPPS"`
	TxPPS           float64 `json:"txPPS"`
	Source          string  `json:"source"`
	Destination     string  `json:"destination"`
	SourcePort      uint16  `json:"sourcePort"`
	DestinationPort uint16  `json:"destinationPort"`
	Protocol        string  `json:"protocol"`
	RxBytes         uint64  `json:"rxBytes"`
	TxBytes         uint64  `json:"txBytes"`
	Packets         uint64  `json:"packets"`
	RxMbps          float64 `json:"rxMbps"`
	TxMbps          float64 `json:"txMbps"`
}
type flowKey struct {
	macProtocol                 string
	vlan, dscp                  int
	source, destination         string
	sourcePort, destinationPort uint16
	protocol                    uint8
}

const torchPacketLimit = 10000 // Per direction, per two-second window.
const torchFlowLimit = 2048

var hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.?$`)
var captureDrops = regexp.MustCompile(`(?m)([0-9]+) packets dropped by kernel`)

// Commands never invoke a shell; both diagnostics have independent concurrency gates.
func (s *Server) toolsAPI(w http.ResponseWriter, r *http.Request) bool {
	if s.pingStreamAPI(w, r) {
		return true
	}
	if r.URL.Path == "/api/tools/bgp" {
		if r.Method != "GET" {
			fail(w, 405, errors.New("use GET"))
			return true
		}
		if !s.Diagnostics.bgp.TryLock() {
			fail(w, 429, errors.New("BGP status is being collected; retry shortly"))
			return true
		}
		defer s.Diagnostics.bgp.Unlock()
		s.Engine.mu.Lock()
		c := s.Engine.Current
		if s.Engine.Pending != nil {
			c = s.Engine.Pending.Proposed
		}
		b := publicConfig(c).BGP
		s.Engine.mu.Unlock()
		result := map[string]any{"config": b, "at": time.Now().UTC().Format(time.RFC3339)}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "vtysh", "-c", "show bgp vrf all summary json")
		output := &limitedOutput{limit: 2 << 20}
		command.Stdout = output
		command.Stderr = &limitedOutput{limit: 4096}
		if err := command.Run(); err != nil || !json.Valid(output.Bytes()) {
			result["error"] = "FRR summary unavailable; check the FRR service"
		} else {
			result["summary"] = json.RawMessage(output.Bytes())
		}
		reply(w, result)
		return true
	}
	if r.URL.Path != "/api/tools/ping" && r.URL.Path != "/api/tools/torch" {
		return false
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		fail(w, 405, errors.New("use POST"))
		return true
	}
	if r.URL.Path == "/api/tools/ping" {
		var req pingRequest
		if err := decode(w, r, &req); err != nil {
			fail(w, 400, err)
			return true
		}
		if err := validatePing(req); err != nil {
			fail(w, 400, err)
			return true
		}
		if !s.Diagnostics.ping.TryLock() {
			fail(w, 429, errors.New("another ping is running; retry shortly"))
			return true
		}
		defer s.Diagnostics.ping.Unlock()
		result, err := runPing(r.Context(), req)
		if err != nil {
			fail(w, 400, err)
		} else {
			reply(w, result)
		}
	} else {
		var req torchRequest
		if err := decode(w, r, &req); err != nil {
			fail(w, 400, err)
			return true
		}
		if err := validateTorch(req); err != nil {
			fail(w, 400, err)
			return true
		}
		if !s.Diagnostics.torch.TryLock() {
			fail(w, 429, errors.New("another Torch sample is running; retry shortly"))
			return true
		}
		defer s.Diagnostics.torch.Unlock()
		s.Engine.mu.Lock()
		runtimeConfig := s.Engine.Current
		if s.Engine.Pending != nil {
			runtimeConfig = s.Engine.Pending.Proposed
		}
		req, resolveErr := resolveTorchNAT(runtimeConfig, req)
		if resolveErr == nil && req.MikroTik {
			req, resolveErr = resolveTorchMikroTik(runtimeConfig, req)
			if resolveErr == nil {
				req, resolveErr = resolveTorchScope(runtimeConfig, req)
			}
		}
		s.Engine.mu.Unlock()
		if resolveErr != nil {
			fail(w, 400, resolveErr)
			return true
		}
		result, err := runTorch(r.Context(), req)
		if err != nil {
			fail(w, 400, err)
		} else {
			reply(w, result)
		}
	}
	return true
}

func validatePing(r pingRequest) error {
	if r.Count < 1 || r.Count > 10 {
		return errors.New("ping count must be 1–10")
	}
	if _, err := netip.ParseAddr(r.Target); err != nil {
		if len(r.Target) > 253 || !hostnamePattern.MatchString(r.Target) || strings.Contains(r.Target, "..") {
			return errors.New("enter an IPv4/IPv6 address or hostname")
		}
		for _, label := range strings.Split(strings.TrimSuffix(r.Target, "."), ".") {
			if len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return errors.New("invalid hostname")
			}
		}
	}
	if r.Interface != "" && !validIface(r.Interface) && r.Interface != "lo" {
		return errors.New("invalid source interface")
	}
	return nil
}

type limitedOutput struct {
	buffer bytes.Buffer
	limit  int
}

func (b *limitedOutput) String() string { return b.buffer.String() }
func (b *limitedOutput) Bytes() []byte  { return b.buffer.Bytes() }
func (b *limitedOutput) Write(p []byte) (int, error) {
	n := len(p)
	left := b.limit - b.buffer.Len()
	if left > 0 {
		if left < len(p) {
			p = p[:left]
		}
		_, _ = b.buffer.Write(p)
	}
	return n, nil
}

func runPing(parent context.Context, r pingRequest) (map[string]any, error) {
	if r.Interface != "" {
		if _, err := net.InterfaceByName(r.Interface); err != nil {
			return nil, errors.New("source interface does not exist")
		}
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	target := r.Target
	if _, err := netip.ParseAddr(target); err != nil {
		dnsCtx, dnsCancel := context.WithTimeout(ctx, 2*time.Second)
		defer dnsCancel()
		addresses, err := net.DefaultResolver.LookupIPAddr(dnsCtx, target)
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("hostname resolution failed")
		}
		target = addresses[0].String()
	}
	args := []string{"-n", "-c", strconv.Itoa(r.Count), "-i", "0.5", "-W", "1", "-w", "8"}
	if r.Interface != "" {
		args = append(args, "-I", r.Interface)
	}
	args = append(args, "--", target)
	command := exec.CommandContext(ctx, "ping", args...)
	command.Env = append(os.Environ(), "LC_ALL=C")
	out := &limitedOutput{limit: 16384}
	command.Stdout = out
	command.Stderr = out
	start := time.Now()
	err := command.Run()
	exit := 0
	if err != nil {
		var e *exec.ExitError
		if errors.As(err, &e) {
			exit = e.ExitCode()
		} else {
			return nil, errors.New("ping could not start; check that iputils-ping is installed")
		}
	}
	if ctx.Err() != nil {
		exit = 124
	}
	return map[string]any{"output": out.String(), "success": exit == 0, "exitCode": exit, "durationMs": time.Since(start).Milliseconds(), "resolvedTarget": target}, nil
}

func validateTorch(r torchRequest) error {
	if r.Scope != nil && !r.MikroTik {
		return errors.New("scoped Torch requires bidirectional capture mode")
	}
	if !validIface(r.Interface) {
		return errors.New("choose a network interface or VLAN")
	}
	if r.MikroTik {
		return validateTorchMikroTik(r)
	}
	if r.Protocol != "all" && r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "icmp" {
		return errors.New("protocol must be all, tcp, udp or icmp")
	}
	if r.Port < 0 || r.Port > 65535 {
		return errors.New("port must be 1–65535, or 0 for any")
	}
	if r.Port != 0 && r.Protocol == "icmp" {
		return errors.New("ICMP has no port filter")
	}
	if r.Address != "" {
		if _, err := netip.ParseAddr(r.Address); err != nil {
			if p, e := netip.ParsePrefix(r.Address); e != nil || p.Masked() != p {
				return errors.New("address filter must be an IP or canonical subnet")
			}
		}
	}
	return nil
}

func torchFilter(r torchRequest) string {
	terms := []string{"(ip or ip6)"}
	if r.Protocol == "icmp" {
		terms = append(terms, "(icmp or icmp6)")
	} else if r.Protocol != "all" {
		terms = append(terms, r.Protocol)
	}
	addresses := torchAddresses(r)
	if len(addresses) > 0 {
		matches := []string{}
		for _, address := range addresses {
			if strings.Contains(address, "/") {
				matches = append(matches, "net "+address)
			} else {
				matches = append(matches, "host "+address)
			}
		}
		terms = append(terms, "("+strings.Join(matches, " or ")+")")
	}
	if r.Port > 0 {
		terms = append(terms, "(tcp or udp)", "port "+strconv.Itoa(r.Port))
	}
	plain := strings.Join(terms, " and ")
	// The vlan primitive advances libpcap offsets, so clauses must be in this order.
	return "(" + plain + ") or (vlan and (" + plain + ")) or (vlan and (" + plain + "))"
}

func packetFlow(p []byte) (flowKey, bool) {
	var k flowKey
	if len(p) < 14 {
		return k, false
	}
	kind := binary.BigEndian.Uint16(p[12:14])
	offset := 14
	for tags := 0; (kind == 0x8100 || kind == 0x88a8) && tags < 2; tags++ {
		if len(p) < offset+4 {
			return k, false
		}
		kind = binary.BigEndian.Uint16(p[offset+2 : offset+4])
		offset += 4
	}
	p = p[offset:]
	fragment := false
	pos := 0
	switch kind {
	case 0x0800:
		if len(p) < 20 || p[0]>>4 != 4 {
			return k, false
		}
		pos = int(p[0]&15) * 4
		if pos < 20 || len(p) < pos || int(binary.BigEndian.Uint16(p[2:4])) < pos {
			return k, false
		}
		k.source = netip.AddrFrom4([4]byte(p[12:16])).String()
		k.destination = netip.AddrFrom4([4]byte(p[16:20])).String()
		k.protocol = p[9]
		fragment = binary.BigEndian.Uint16(p[6:8])&0x1fff != 0
	case 0x86dd:
		if len(p) < 40 || p[0]>>4 != 6 {
			return k, false
		}
		k.source = netip.AddrFrom16([16]byte(p[8:24])).String()
		k.destination = netip.AddrFrom16([16]byte(p[24:40])).String()
		k.protocol = p[6]
		pos = 40
		for extensions := 0; extensions < 8; extensions++ {
			next := k.protocol
			if next != 0 && next != 43 && next != 60 && next != 44 && next != 51 {
				break
			}
			if len(p) < pos+2 {
				return k, true
			}
			length := (int(p[pos+1]) + 1) * 8
			if next == 44 {
				length = 8
				if len(p) < pos+8 {
					return k, true
				}
				fragment = binary.BigEndian.Uint16(p[pos+2:pos+4])&0xfff8 != 0
			}
			if next == 51 {
				length = (int(p[pos+1]) + 2) * 4
			}
			k.protocol = p[pos]
			pos += length
			if fragment {
				break
			}
		}
	default:
		return k, false
	}
	if !fragment && (k.protocol == 6 || k.protocol == 17 || k.protocol == 132) && len(p) >= pos+4 {
		k.sourcePort = binary.BigEndian.Uint16(p[pos : pos+2])
		k.destinationPort = binary.BigEndian.Uint16(p[pos+2 : pos+4])
	}
	return k, true
}

type captureResult struct {
	flows    map[flowKey]*torchFlow
	packets  uint64
	bytes    uint64
	matched  uint64
	dropped  uint64
	overflow uint64
	limited  bool
	err      error
}

func readCapture(reader io.Reader) (captureResult, error) {
	result := captureResult{flows: map[flowKey]*torchFlow{}}
	header := make([]byte, 24)
	if _, err := io.ReadFull(reader, header); err != nil {
		return result, errors.New("capture did not produce a pcap header")
	}
	var order binary.ByteOrder
	switch string(header[:4]) {
	case "\xd4\xc3\xb2\xa1", "\x4d\x3c\xb2\xa1":
		order = binary.LittleEndian
	case "\xa1\xb2\xc3\xd4", "\xa1\xb2\x3c\x4d":
		order = binary.BigEndian
	default:
		return result, errors.New("unsupported capture format")
	}
	if order.Uint32(header[20:24]) != 1 {
		return result, errors.New("Torch currently requires an Ethernet interface or VLAN")
	}
	record := make([]byte, 16)
	packet := make([]byte, 128)
	for result.packets < torchPacketLimit {
		if _, err := io.ReadFull(reader, record); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return result, errors.New("incomplete capture record")
		}
		size, wire := order.Uint32(record[8:12]), order.Uint32(record[12:16])
		if size > 128 || size > wire {
			return result, errors.New("invalid capture packet length")
		}
		if _, err := io.ReadFull(reader, packet[:size]); err != nil {
			return result, errors.New("incomplete captured packet")
		}
		result.packets++
		result.bytes += uint64(wire)
		result.matched++
		key, ok := packetFlow(packet[:size])
		if !ok {
			continue
		}
		flow := result.flows[key]
		if flow == nil {
			if len(result.flows) >= torchFlowLimit {
				result.overflow++
				continue
			}
			flow = &torchFlow{Source: key.source, Destination: key.destination, SourcePort: key.sourcePort, DestinationPort: key.destinationPort, Protocol: map[uint8]string{1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}[key.protocol]}
			if flow.Protocol == "" {
				flow.Protocol = strconv.Itoa(int(key.protocol))
			}
			result.flows[key] = flow
		}
		flow.RxBytes += uint64(wire)
		flow.Packets++
		flow.RxPackets++
	}
	result.limited = result.packets >= torchPacketLimit
	return result, nil
}

func captureDirection(ctx context.Context, r torchRequest, direction string) captureResult {
	result := captureResult{}
	if r.MikroTik && ((r.Direction == "rx" && direction == "out") || (r.Direction == "tx" && direction == "in")) {
		return captureResult{flows: map[flowKey]*torchFlow{}}
	}
	filter := torchFilter(r)
	if r.MikroTik {
		filter = torchMikroTikFilter(r, direction)
	}
	command := exec.CommandContext(ctx, "tcpdump", "-p", "-n", "-i", r.Interface, "-Q", direction, "-s", "128", "-B", "1024", "-c", strconv.Itoa(torchPacketLimit), "-U", "-w", "-", filter)
	if r.MikroTik {
		command.Args = append([]string{command.Args[0], "--immediate-mode"}, command.Args[1:]...)
	}
	command.Env = append(os.Environ(), "LC_ALL=C")
	command.Cancel = func() error { return command.Process.Signal(os.Interrupt) }
	command.WaitDelay = 500 * time.Millisecond
	stderr := &limitedOutput{limit: 8192}
	command.Stderr = stderr
	stdout, err := command.StdoutPipe()
	if err != nil {
		result.err = err
		return result
	}
	if err = command.Start(); err != nil {
		result.err = errors.New("tcpdump could not start; check that it is installed")
		return result
	}
	var readErr error
	if r.MikroTik {
		result, readErr = readTorchMikroTikCapture(stdout, r, direction)
	} else {
		result, readErr = readCapture(stdout)
	}
	if readErr != nil {
		_ = command.Process.Signal(os.Interrupt)
	}
	err = command.Wait()
	if readErr != nil {
		result.err = readErr
	} else if err != nil && ctx.Err() == nil {
		result.err = fmt.Errorf("capture failed: %s", strings.TrimSpace(stderr.String()))
	}
	if match := captureDrops.FindStringSubmatch(stderr.String()); len(match) == 2 {
		result.dropped, _ = strconv.ParseUint(match[1], 10, 64)
	}
	return result
}

func interfaceBytes(name string) (uint64, uint64, error) {
	read := func(field string) (uint64, error) {
		b, err := os.ReadFile("/sys/class/net/" + name + "/statistics/" + field)
		if err != nil {
			return 0, err
		}
		return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	rx, err := read("rx_bytes")
	if err != nil {
		return 0, 0, err
	}
	tx, err := read("tx_bytes")
	return rx, tx, err
}

func runTorch(parent context.Context, r torchRequest) (map[string]any, error) {
	if r.MikroTik {
		var err error
		r, err = prepareTorchMikroTik(r)
		if err != nil {
			return nil, err
		}
	}
	iface, err := net.InterfaceByName(r.Interface)
	if err != nil {
		return nil, errors.New("selected interface no longer exists")
	}
	if len(iface.HardwareAddr) != 6 {
		return nil, errors.New("Torch requires an Ethernet interface or VLAN")
	}
	rx0, tx0, err := interfaceBytes(r.Interface)
	if err != nil {
		return nil, errors.New("interface counters unavailable")
	}
	start := time.Now()
	window := 2 * time.Second
	if r.MikroTik {
		seconds := r.SampleSeconds
		if seconds == 0 {
			seconds = 1
		}
		window = time.Duration(seconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, window)
	defer cancel()
	var inbound, outbound captureResult
	var wait sync.WaitGroup
	wait.Add(2)
	go func() { defer wait.Done(); inbound = captureDirection(ctx, r, "in") }()
	go func() { defer wait.Done(); outbound = captureDirection(ctx, r, "out") }()
	wait.Wait()
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	if inbound.err != nil {
		return nil, inbound.err
	}
	if outbound.err != nil {
		return nil, outbound.err
	}
	// Preserve the requested sample denominator if a packet cap ends capture early.
	if remaining := window - time.Since(start); remaining > 0 {
		select {
		case <-time.After(remaining):
		case <-parent.Done():
			return nil, parent.Err()
		}
	}
	seconds := time.Since(start).Seconds()
	rx1, tx1, err := interfaceBytes(r.Interface)
	if err != nil {
		return nil, errors.New("interface counters unavailable")
	}
	flows := inbound.flows
	for key, v := range outbound.flows {
		f := flows[key]
		if f == nil {
			copy := *v
			copy.TxBytes = v.RxBytes
			copy.RxBytes = 0
			copy.TxPackets = v.RxPackets
			copy.RxPackets = 0
			flows[key] = &copy
		} else {
			f.TxBytes += v.RxBytes
			f.TxPackets += v.RxPackets
			f.Packets += v.Packets
		}
	}
	rows := make([]*torchFlow, 0, len(flows))
	for _, f := range flows {
		f.RxPPS = float64(f.RxPackets) / seconds
		f.TxPPS = float64(f.TxPackets) / seconds
		f.RxMbps = float64(f.RxBytes) * 8 / seconds / 1e6
		f.TxMbps = float64(f.TxBytes) * 8 / seconds / 1e6
		rows = append(rows, f)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].RxBytes+rows[i].TxBytes > rows[j].RxBytes+rows[j].TxBytes })
	flowCount := len(rows)
	maxRows := 100
	if r.MikroTik && r.MaxRows > 0 {
		maxRows = r.MaxRows
	}
	if len(rows) > maxRows {
		rows = rows[:maxRows]
	}
	var rx, tx uint64
	if rx1 >= rx0 {
		rx = rx1 - rx0
	}
	if tx1 >= tx0 {
		tx = tx1 - tx0
	}
	return map[string]any{"mikrotik": r.MikroTik, "collect": r.Collect, "sourceFilters": r.resolvedSources, "destinationFilters": r.resolvedDestinations, "direction": r.Direction, "matchedRxPPS": float64(inbound.matched) / seconds, "matchedTxPPS": float64(outbound.matched) / seconds, "addressFilter": r.Address, "captureAddresses": torchAddresses(r), "natMappings": r.NATMappings, "sharedPublicIP": r.SharedPublicIP, "interfaceRole": r.InterfaceRole, "matchedRxMbps": float64(inbound.bytes) * 8 / seconds / 1e6, "matchedTxMbps": float64(outbound.bytes) * 8 / seconds / 1e6, "interface": r.Interface, "seconds": seconds, "flows": rows, "flowCount": flowCount, "capturedPackets": inbound.packets + outbound.packets, "packetLimit": torchPacketLimit * 2, "limited": inbound.limited || outbound.limited, "droppedPackets": inbound.dropped + outbound.dropped, "untrackedPackets": inbound.overflow + outbound.overflow, "rxMbps": float64(rx) * 8 / seconds / 1e6, "txMbps": float64(tx) * 8 / seconds / 1e6, "at": time.Now().UTC().Format(time.RFC3339)}, nil
}

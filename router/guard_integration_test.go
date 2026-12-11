package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func guardFixture() Config {
	return Config{ForwardingGuards: []ForwardingGuard{{Name: "Provider only", Ingress: "lan0", Destination: "198.18.0.0/24", Egress: "wan1"}}}
}

func guardPackets(t *testing.T, tableName, chain string) uint64 {
	t.Helper()
	out := mustRun(t, cmd("nft", "-j", "list", "table", "inet", tableName))
	var listing struct {
		NFTables []struct {
			Rule *struct {
				Chain string `json:"chain"`
				Expr  []struct {
					Counter *struct {
						Packets uint64 `json:"packets"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &listing); err != nil {
		t.Fatal(err)
	}
	var total uint64
	for _, entry := range listing.NFTables {
		if entry.Rule == nil || (chain != "" && entry.Rule.Chain != chain) {
			continue
		}
		for _, expr := range entry.Rule.Expr {
			if expr.Counter != nil {
				total += expr.Counter.Packets
			}
		}
	}
	return total
}

// The child runs only inside disposable endpoint namespaces created below. It
// supplies a persistent TCP stream so withdrawal tests exercise an established
// connection, not just a new SYN or a route-lookup simulation.
func TestGuardPacketHelper(t *testing.T) {
	role := os.Getenv("NATDECK_GUARD_PACKET_ROLE")
	if role == "" {
		t.Skip("packet helper")
	}
	address := os.Getenv("NATDECK_GUARD_PACKET_ADDRESS")
	if role == "server" {
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		fmt.Println("GUARD-READY")
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				scanner := bufio.NewScanner(conn)
				for scanner.Scan() {
					_, _ = fmt.Fprintf(conn, "%s:%s\n", os.Getenv("NATDECK_GUARD_PACKET_LABEL"), scanner.Text())
				}
			}()
		}
	}
	conn, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		if timeout, ok := err.(net.Error); role == "probe" && ok && timeout.Timeout() {
			fmt.Println("GUARD-DROP")
			return
		}
		t.Fatal(err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	exchange := func(token string) {
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintln(conn, token); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				fmt.Println("GUARD-DROP")
				return
			}
			t.Fatal(err)
		}
		fmt.Println("GUARD-REPLY:" + strings.TrimSpace(line))
	}
	if role == "probe" {
		exchange("probe")
		return
	}
	fmt.Println("GUARD-READY")
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		exchange(scanner.Text())
	}
}

type guardChild struct {
	input io.WriteCloser
	lines <-chan string
}

func startGuardChild(t *testing.T, ns, role, address, label string) guardChild {
	t.Helper()
	child := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run", "^TestGuardPacketHelper$")
	child.Env = append(os.Environ(), "NATDECK_GUARD_PACKET_ROLE="+role, "NATDECK_GUARD_PACKET_ADDRESS="+address, "NATDECK_GUARD_PACKET_LABEL="+label)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = input.Close(); _ = child.Process.Kill(); _ = child.Wait() })
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()
	result := guardChild{input: input, lines: lines}
	if role != "probe" {
		result.want(t, "GUARD-READY")
	}
	return result
}

func (child guardChild) want(t *testing.T, expected string) {
	t.Helper()
	select {
	case line, ok := <-child.lines:
		if !ok || line != expected {
			t.Fatalf("packet helper expected %q, got %q (open=%v)", expected, line, ok)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("packet helper timed out waiting for %q", expected)
	}
}

func guardProbe(t *testing.T, ns, address, want string) {
	t.Helper()
	child := startGuardChild(t, ns, "probe", address, "")
	child.want(t, want)
}

func guardEndpointNamespaces(t *testing.T) []string {
	t.Helper()
	names := []string{fmt.Sprintf("nd-guard-%d-client", os.Getpid()), fmt.Sprintf("nd-guard-%d-main", os.Getpid()), fmt.Sprintf("nd-guard-%d-provider", os.Getpid())}
	for i, ns := range names {
		mustRun(t, cmd("ip", "netns", "add", ns))
		ns := ns
		t.Cleanup(func() { _, _ = execute(cmd("ip", "netns", "del", ns)) })
		iface, peer := []string{"lan0", "wan0", "wan1"}[i], fmt.Sprintf("peer%d", i)
		mustRun(t, cmd("ip", "link", "add", iface, "type", "veth", "peer", "name", peer))
		mustRun(t, cmd("ip", "link", "set", peer, "netns", ns))
		mustRun(t, cmd("ip", "link", "set", iface, "up"))
		mustRun(t, cmd("ip", "addr", "add", fmt.Sprintf("10.200.%d.1/24", i), "dev", iface))
		for _, args := range [][]string{{"link", "set", "lo", "up"}, {"link", "set", peer, "up"}, {"addr", "add", fmt.Sprintf("10.200.%d.2/24", i), "dev", peer}, {"route", "add", "default", "via", fmt.Sprintf("10.200.%d.1", i)}} {
			mustRun(t, cmd(append([]string{"ip", "netns", "exec", ns, "ip"}, args...)...))
		}
		if i > 0 {
			mustRun(t, cmd("ip", "netns", "exec", ns, "ip", "addr", "add", "198.18.0.10/32", "dev", "lo"))
		}
	}
	mustRun(t, cmd("ip", "netns", "exec", names[1], "ip", "addr", "add", "198.19.0.10/32", "dev", "lo"))
	mustRun(t, cmd("ip", "route", "add", "default", "via", "10.200.1.2", "dev", "wan0"))
	return names
}

func TestKernelForwardingGuardPacketLifecycle(t *testing.T) {
	e := kernelEngine(t)
	names := guardEndpointNamespaces(t)
	startGuardChild(t, names[1], "server", "198.18.0.10:43210", "main")
	startGuardChild(t, names[2], "server", "198.18.0.10:43210", "provider")
	startGuardChild(t, names[1], "server", "198.19.0.10:43211", "unrelated")
	startGuardChild(t, names[0], "server", "10.200.0.2:43212", "client")
	mustRun(t, cmd("ip", "route", "add", "198.18.0.0/24", "via", "10.200.2.2", "dev", "wan1", "proto", "bgp"))
	c := guardFixture()
	c.ForwardingManaged = true
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	// The first counter proves packets belong to an established conntrack entry;
	// the second would see any packet escaping via the fallback after the guard.
	mustRun(t, Command{Args: []string{"nft", "-f", "-"}, Input: "table inet nd_guard_observer {\n chain established { type filter hook prerouting priority -50; policy accept; iifname \"lan0\" ip daddr 198.18.0.0/24 ct state established counter; }\n chain escaped { type filter hook forward priority 0; policy accept; iifname \"lan0\" ip daddr 198.18.0.0/24 oifname \"wan0\" counter; }\n}\n"})
	stream := startGuardChild(t, names[0], "client", "198.18.0.10:43210", "")
	if _, err := fmt.Fprintln(stream.input, "before-withdrawal"); err != nil {
		t.Fatal(err)
	}
	stream.want(t, "GUARD-REPLY:provider:before-withdrawal")
	guardProbe(t, names[0], "198.19.0.10:43211", "GUARD-REPLY:unrelated:probe")
	guardProbe(t, names[2], "10.200.0.2:43212", "GUARD-REPLY:client:probe")
	if got := guardPackets(t, "natdeck_guard", ""); got != 0 {
		t.Fatalf("guard dropped permitted traffic: %d", got)
	}
	beforeEstablished := guardPackets(t, "nd_guard_observer", "established")
	beforeEscape := guardPackets(t, "nd_guard_observer", "escaped")
	mustRun(t, cmd("ip", "route", "del", "198.18.0.0/24", "via", "10.200.2.2", "dev", "wan1", "proto", "bgp"))
	if _, err := fmt.Fprintln(stream.input, "after-withdrawal"); err != nil {
		t.Fatal(err)
	}
	stream.want(t, "GUARD-DROP")
	if got := guardPackets(t, "natdeck_guard", ""); got == 0 {
		t.Fatal("existing connection did not hit the forwarding guard")
	}
	if got := guardPackets(t, "nd_guard_observer", "established"); got <= beforeEstablished {
		t.Fatal("withdrawal did not exercise an established conntrack flow")
	}
	if got := guardPackets(t, "nd_guard_observer", "escaped"); got != beforeEscape {
		t.Fatal("established connection escaped through the default route")
	}
	_ = stream.input.Close()
	guardProbe(t, names[0], "198.18.0.10:43210", "GUARD-DROP")
	guardProbe(t, names[0], "198.19.0.10:43211", "GUARD-REPLY:unrelated:probe")
	guardProbe(t, names[2], "10.200.0.2:43212", "GUARD-REPLY:client:probe")

	// An unrelated route transaction must retain the already committed guard,
	// including when that later transaction is rolled back.
	unrelated := e.Current
	unrelated.Routes = []Route{{Destination: "203.0.113.0/24", Gateway: "10.200.1.2", Interface: "wan0", Metric: 100}}
	if _, err := e.apply(unrelated); err != nil {
		t.Fatal(err)
	}
	guardProbe(t, names[0], "198.18.0.10:43210", "GUARD-DROP")
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	guardProbe(t, names[0], "198.18.0.10:43210", "GUARD-DROP")
	if out := mustRun(t, cmd("ip", "route", "show", "exact", "203.0.113.0/24")); strings.TrimSpace(out) != "" {
		t.Fatal("unrelated route survived rollback: ", out)
	}

	disabled := e.Current
	disabled.ForwardingGuards = append([]ForwardingGuard{}, e.Current.ForwardingGuards...)
	disabled.ForwardingGuards[0].Disabled = true
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	guardProbe(t, names[0], "198.18.0.10:43210", "GUARD-REPLY:main:probe")
	if got := guardPackets(t, "nd_guard_observer", "escaped"); got <= beforeEscape {
		t.Fatal("disabled guard did not permit the real default path")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	guardProbe(t, names[0], "198.18.0.10:43210", "GUARD-DROP")

	// Rules match interface names so loss of the allowed link must not erase the
	// prohibition or permit a fallback through an available but wrong interface.
	for _, args := range [][]string{{"ip", "link", "set", "wan1", "down"}, {"ip", "link", "delete", "wan1"}} {
		mustRun(t, cmd(args...))
		before := guardPackets(t, "natdeck_guard", "")
		guardProbe(t, names[0], "198.18.0.10:43210", "GUARD-DROP")
		if got := guardPackets(t, "natdeck_guard", ""); got <= before {
			t.Fatal("unavailable allowed egress did not fail closed")
		}
	}
}

func TestKernelForwardingGuardRestoreOrdering(t *testing.T) {
	e := kernelEngine(t)
	for _, iface := range []string{"lan0", "wan1"} {
		mustRun(t, cmd("ip", "link", "add", iface, "type", "dummy"))
		mustRun(t, cmd("ip", "link", "set", iface, "up"))
	}
	c := guardFixture()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(mustRun(t, cmd("sysctl", "-n", "net.ipv4.ip_forward"))); got != "0" {
		t.Fatal("installing only a guard enabled forwarding: ", got)
	}
	keepForTest(t, e)
	c = e.Current
	c.ForwardingManaged = true
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	var saved Config
	b, err := os.ReadFile(filepath.Join(e.Dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.ForwardingGuards) != 1 || saved.ForwardingGuards[0].Disabled {
		t.Fatal("committed guard was not saved")
	}
	mustRun(t, cmd("nft", "delete", "table", "inet", "natdeck_guard"))
	mustRun(t, cmd("sysctl", "-w", "net.ipv4.ip_forward=0"))
	checkedBeforeForwarding := false
	var runObserved func(Command) (string, error)
	runObserved = func(c Command) (string, error) {
		// Observe nested commands at execution time, preserving their ordering.
		// Inspecting a whole sequence in advance could falsely report a missing
		// guard even when an earlier command in that sequence installs it.
		if len(c.Sequence) > 0 {
			for _, nested := range c.Sequence {
				if _, err := runObserved(nested); err != nil {
					return "", err
				}
			}
			return "", nil
		}
		if len(c.Args) == 3 && c.Args[0] == "sysctl" && c.Args[1] == "-w" && (c.Args[2] == "net.ipv4.ip_forward=1" || c.Args[2] == "net/ipv4/ip_forward=1") {
			out := mustRun(t, cmd("nft", "list", "table", "inet", "natdeck_guard"))
			if !strings.Contains(out, "198.18.0.0/24") || !strings.Contains(out, "drop") {
				t.Fatal("restore enabled forwarding before rebuilding guard: ", out)
			}
			checkedBeforeForwarding = true
		}
		return execute(c)
	}
	restarted := &Engine{Dir: e.Dir, Current: saved, Run: runObserved}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	if !checkedBeforeForwarding {
		t.Fatal("restore test never observed forwarding enable")
	}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal("idempotent restore: ", err)
	}
	if out := mustRun(t, cmd("nft", "list", "table", "inet", "natdeck_guard")); !strings.Contains(out, "198.18.0.0/24") {
		t.Fatal("restored guard missing: ", out)
	}
	// A saved disabled guard leaves no table. Restoration must also remove an
	// owned stale table left from an older enabled state, then remain idempotent.
	disabled := restarted.Current
	disabled.ForwardingGuards = append([]ForwardingGuard{}, restarted.Current.ForwardingGuards...)
	disabled.ForwardingGuards[0].Disabled = true
	if _, err := restarted.apply(disabled); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, restarted)
	if out, err := execute(cmd("nft", "list", "table", "inet", "natdeck_guard")); err == nil {
		t.Fatal("disabling the last guard retained its table: ", out)
	}
	mustRun(t, guardCommand(guardNFT(c)))
	restarted = &Engine{Dir: restarted.Dir, Current: restarted.Current, Run: execute}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	if out, err := execute(cmd("nft", "list", "table", "inet", "natdeck_guard")); err == nil {
		t.Fatal("disabled guard restoration retained a stale table: ", out)
	}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal("repeat disabled restore: ", err)
	}
	if out, err := execute(cmd("nft", "list", "table", "inet", "natdeck_guard")); err == nil {
		t.Fatal("disabled guard restoration recreated its table: ", out)
	}
}

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func policyFixture() Config {
	return Config{
		PolicyTables: []PolicyTable{{ID: 1100, Name: "Transit", Gateway: "192.168.20.2", Interface: "eth0", Metric: 100}},
		PolicyRules:  []PolicyRule{{Name: "Selected destinations", TableID: 1100, Source: "10.42.0.0/24", Ingress: "lan0", Destinations: []string{"198.18.0.0/24", "198.19.0.0/24"}, Priority: 100}},
	}
}

func copyPolicyConfig(c Config) Config {
	c.PolicyTables = append([]PolicyTable{}, c.PolicyTables...)
	c.PolicyRules = append([]PolicyRule{}, c.PolicyRules...)
	for i := range c.PolicyRules {
		c.PolicyRules[i].Destinations = append([]string{}, c.PolicyRules[i].Destinations...)
	}
	return c
}

func TestPolicyValidation(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"reserved table", func(c *Config) { c.PolicyTables[0].ID = 254 }},
		{"low table", func(c *Config) { c.PolicyTables[0].ID = 99 }},
		{"high table", func(c *Config) { c.PolicyTables[0].ID = 20000 }},
		{"unknown table", func(c *Config) { c.PolicyRules[0].TableID = 1101 }},
		{"delete referenced table", func(c *Config) { c.PolicyTables = nil }},
		{"delete table referenced by disabled rule", func(c *Config) { c.PolicyRules[0].Disabled = true; c.PolicyTables = nil }},
		{"uncanonical destination", func(c *Config) { c.PolicyRules[0].Destinations = []string{"10.0.0.1/24"} }},
		{"IPv6 destination", func(c *Config) { c.PolicyRules[0].Destinations = []string{"2001:db8::/32"} }},
		{"no destinations", func(c *Config) { c.PolicyRules[0].Destinations = nil }},
		{"noncanonical source", func(c *Config) { c.PolicyRules[0].Source = "10.42.0.1/24" }},
		{"shared unrestricted source", func(c *Config) { c.PolicyRules[0].Ingress = "eth0"; c.PolicyRules[0].Source = "0.0.0.0/0" }},
		{"duplicate priority", func(c *Config) {
			c.PolicyRules = append(c.PolicyRules, c.PolicyRules[0])
			c.PolicyRules[1].Name = "Other"
		}},
		{"duplicate table name", func(c *Config) {
			c.PolicyTables = append(c.PolicyTables, c.PolicyTables[0])
			c.PolicyTables[1].ID = 1101
		}},
		{"prefix limit", func(c *Config) {
			c.PolicyRules[0].Destinations = make([]string, 8193)
			for i := range c.PolicyRules[0].Destinations {
				c.PolicyRules[0].Destinations[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
			}
		}},
		{"flow offload", func(c *Config) {
			c.NAT = NAT{Enabled: true, WAN: "eth0", LAN: "lan0", Subnets: []string{"10.42.0.0/24"}, FlowOffload: true}
		}},
	}
	if err := validatePolicy(policyFixture()); err != nil {
		t.Fatal("valid policy rejected: ", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := policyFixture()
			tc.edit(&c)
			if err := validatePolicy(c); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
}

func TestPolicyNFTBoundaries(t *testing.T) {
	c := policyFixture()
	rules := policyNFT(c)
	for _, want := range []string{"natdeck_policy", "interval", "prerouting", "198.18.0.0/24", "198.19.0.0/24", "10.42.0.0/24", "lan0", "111.1.1.30", "111.1.1.254", "fib daddr type local", "meta mark != 0 return"} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing policy guard or selector %q", want)
		}
	}
	if strings.Contains(rules, "hook output") {
		t.Fatal("policy must not classify router-originated management traffic")
	}
	c.PolicyRules[0].Disabled = true
	if strings.Contains(policyNFT(c), "198.18.0.0/24") {
		t.Fatal("disabled policy still classifies packets")
	}
	c.PolicyRules[0].Disabled = false
	c.PolicyTables[0].Disabled = true
	if strings.Contains(policyNFT(c), "198.18.0.0/24") {
		t.Fatal("disabled table still classifies its rules")
	}
}

func policyKernel(t *testing.T) (*Engine, Config) {
	t.Helper()
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "addr", "add", "192.168.20.1/24", "dev", "eth0"))
	mustRun(t, cmd("ip", "link", "add", "lan0", "type", "dummy"))
	mustRun(t, cmd("ip", "link", "set", "lan0", "up"))
	mustRun(t, cmd("ip", "addr", "add", "10.42.0.1/24", "dev", "lan0"))
	return e, policyFixture()
}

func policyTableOutput(t *testing.T, id int) string {
	t.Helper()
	out, err := execute(cmd("ip", "-4", "route", "show", "table", strconv.Itoa(id)))
	if err != nil && !strings.Contains(out+err.Error(), "FIB table does not exist") {
		t.Fatal(err)
	}
	return out
}

func TestKernelPolicyLifecycle(t *testing.T) {
	e, c := policyKernel(t)
	mustRun(t, cmd("ip", "route", "add", "default", "via", "192.168.20.254", "dev", "eth0"))
	mainBefore := mustRun(t, cmd("ip", "-4", "route", "show", "table", "main"))
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.2") {
		t.Fatal(out)
	}
	if out := mustRun(t, cmd("ip", "-4", "rule", "show")); !strings.Contains(out, "11100:") || !strings.Contains(out, "lookup 1100") {
		t.Fatal(out)
	}
	if out := mustRun(t, cmd("nft", "list", "table", "inet", "natdeck_policy")); !strings.Contains(out, "198.18.0.0/24") {
		t.Fatal(out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := policyTableOutput(t, 1100); strings.Contains(out, "default") {
		t.Fatal("rollback left policy route: ", out)
	}
	if out := mustRun(t, cmd("ip", "-4", "rule", "show")); strings.Contains(out, "lookup 1100") {
		t.Fatal("rollback left policy lookup: ", out)
	}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	deleteReferenced := copyPolicyConfig(e.Current)
	deleteReferenced.PolicyTables = nil
	if _, err := e.apply(deleteReferenced); err == nil {
		t.Fatal("table deletion accepted with retained rule references")
	}
	if e.Pending != nil {
		t.Fatal("rejected table deletion opened an apply transaction")
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.2") {
		t.Fatal("rejected deletion changed table routes: ", out)
	}
	updated := copyPolicyConfig(e.Current)
	updated.PolicyTables[0].Gateway = "192.168.20.3"
	if _, err := e.apply(updated); err != nil {
		t.Fatal(err)
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.3") {
		t.Fatal("gateway update missing: ", out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.2") {
		t.Fatal("gateway rollback missing: ", out)
	}
	disabled := copyPolicyConfig(e.Current)
	disabled.PolicyRules[0].Disabled = true
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if out, _ := execute(cmd("nft", "list", "table", "inet", "natdeck_policy")); strings.Contains(out, "198.18.0.0/24") {
		t.Fatal("disabled rule still active: ", out)
	}
	if !e.Current.PolicyRules[0].Disabled || len(e.Current.PolicyRules[0].Destinations) != 2 {
		t.Fatal("disabled rule lost saved prefixes")
	}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	disabled = copyPolicyConfig(e.Current)
	disabled.PolicyTables[0].Disabled = true
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	if out, _ := execute(cmd("nft", "list", "table", "inet", "natdeck_policy")); strings.Contains(out, "198.18.0.0/24") {
		t.Fatal("disabled table still classifies packets: ", out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	// Remove only owned objects to emulate loss across a reboot.
	mustRun(t, cmd("nft", "delete", "table", "inet", "natdeck_policy"))
	mustRun(t, cmd("ip", "-4", "rule", "del", "pref", "11100"))
	mustRun(t, cmd("ip", "-4", "route", "flush", "table", "1100"))
	restarted := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	e = restarted
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.2") {
		t.Fatal("boot restore missing: ", out)
	}
	if err := e.restoreManaged(); err != nil {
		t.Fatal("repeat policy restoration: ", err)
	}
	if _, err := e.apply(Config{}); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-4", "rule", "show")); strings.Contains(out, "lookup 1100") {
		t.Fatal("removal left rule: ", out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.2") {
		t.Fatal("remove rollback missing: ", out)
	}
	if after := mustRun(t, cmd("ip", "-4", "route", "show", "table", "main")); after != mainBefore {
		t.Fatalf("main routing changed:\nbefore %s\nafter %s", mainBefore, after)
	}
}

func TestKernelPolicyOwnershipCollision(t *testing.T) {
	e, c := policyKernel(t)
	mustRun(t, cmd("ip", "route", "add", "table", "1100", "203.0.113.0/24", "dev", "eth0", "proto", "static"))
	if _, err := e.plan(c); err == nil {
		t.Fatal("policy adopted an occupied table")
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "203.0.113.0/24") {
		t.Fatal("preflight changed external route")
	}
	mustRun(t, cmd("ip", "route", "del", "table", "1100", "203.0.113.0/24", "dev", "eth0"))
	mustRun(t, cmd("ip", "rule", "add", "pref", "11100", "from", "10.90.0.0/24", "lookup", "main"))
	if _, err := e.plan(c); err == nil {
		t.Fatal("policy adopted an occupied rule priority")
	}
	if out := mustRun(t, cmd("ip", "rule", "show")); !strings.Contains(out, "from 10.90.0.0/24 lookup main") {
		t.Fatal("preflight changed external rule")
	}
}

func TestKernelPolicyBulkPrefixes(t *testing.T) {
	e, c := policyKernel(t)
	c.PolicyRules[0].Destinations = make([]string, 8192)
	// Gaps prevent interval auto-merge from reducing this to one large prefix.
	for i := range c.PolicyRules[0].Destinations {
		c.PolicyRules[0].Destinations[i] = fmt.Sprintf("10.%d.%d.0/24", i/128, (i%128)*2)
	}
	plan, err := e.apply(c)
	if err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if len(e.Current.PolicyRules[0].Destinations) != 8192 {
		t.Fatal("bulk destination list was not preserved")
	}
	if len(plan.Steps) > 100 {
		t.Fatalf("bulk prefixes expanded into %d apply steps", len(plan.Steps))
	}
	lookups := mustRun(t, cmd("ip", "-4", "rule", "show"))
	if count := strings.Count(lookups, "lookup 1100"); count != 1 {
		t.Fatalf("expected one table selector for 8192 prefixes, got %d: %s", count, lookups)
	}
	rules := mustRun(t, cmd("nft", "list", "table", "inet", "natdeck_policy"))
	for _, destination := range []string{"10.0.0.0/24", "10.63.254.0/24"} {
		if !strings.Contains(rules, destination) {
			t.Fatalf("installed nftables set missing bulk boundary %s", destination)
		}
	}
	if count := strings.Count(rules, "meta mark set"); count != 1 {
		t.Fatalf("expected one classification rule for bulk set, got %d", count)
	}
}

func TestKernelPolicyCombinedAddressRemoval(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "link", "add", "lan0", "type", "dummy"))
	mustRun(t, cmd("ip", "link", "set", "lan0", "up"))
	c := policyFixture()
	c.Addresses = []Address{{Interface: "eth0", CIDR: "192.168.20.1/24"}, {Interface: "lan0", CIDR: "10.42.0.1/24"}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if _, err := e.apply(Config{}); err != nil {
		t.Fatal("combined removal of owned policy and its gateway address: ", err)
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0")); strings.Contains(out, "192.168.20.1/24") {
		t.Fatal("removed policy address still present: ", out)
	}
	if out := policyTableOutput(t, 1100); strings.Contains(out, "default") {
		t.Fatal("combined removal left policy routes: ", out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal("combined removal rollback: ", err)
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0")); !strings.Contains(out, "192.168.20.1/24") {
		t.Fatal("rollback did not restore gateway address: ", out)
	}
	if out := policyTableOutput(t, 1100); !strings.Contains(out, "default via 192.168.20.2") {
		t.Fatal("rollback did not restore policy after its address: ", out)
	}
}

// Child helper runs only in explicitly created test endpoint namespaces.
func TestPolicyPacketHelper(t *testing.T) {
	role := os.Getenv("NATDECK_POLICY_PACKET_HELPER")
	if role == "" {
		t.Skip("packet-test subprocess only")
	}
	address := os.Getenv("NATDECK_POLICY_PACKET_ADDRESS")
	if role == "client" {
		conn, err := net.DialTimeout("tcp4", address, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		b, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("PACKET-RESULT:" + string(b))
		return
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fmt.Println("PACKET-SERVER-READY")
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, role)
		_ = conn.Close()
	}
}

func policyPacketServer(t *testing.T, ns, address, label string) {
	t.Helper()
	child := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run", "^TestPolicyPacketHelper$")
	child.Env = append(os.Environ(), "NATDECK_POLICY_PACKET_HELPER="+label, "NATDECK_POLICY_PACKET_ADDRESS="+address)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	ready := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if scanner.Text() == "PACKET-SERVER-READY" {
				ready <- true
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("packet server exited before ready")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("packet server not ready")
	}
}

func policyPacketClient(t *testing.T, ns, want string) {
	t.Helper()
	child := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run", "^TestPolicyPacketHelper$")
	child.Env = append(os.Environ(), "NATDECK_POLICY_PACKET_HELPER=client", "NATDECK_POLICY_PACKET_ADDRESS=198.18.0.10:43210")
	out, err := child.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PACKET-RESULT:"+want) {
		t.Fatalf("packet should reach %s; error=%v output=%s", want, err, out)
	}
}

func TestKernelPolicyPacketRouting(t *testing.T) {
	e := kernelEngine(t)
	names := []string{fmt.Sprintf("nd-pbr-%d-client", os.Getpid()), fmt.Sprintf("nd-pbr-%d-main", os.Getpid()), fmt.Sprintf("nd-pbr-%d-policy", os.Getpid())}
	for i, ns := range names {
		mustRun(t, cmd("ip", "netns", "add", ns))
		ns := ns
		t.Cleanup(func() { _, _ = execute(cmd("ip", "netns", "del", ns)) })
		rootName := []string{"lan0", "wan0", "wan1"}[i]
		peerName := fmt.Sprintf("peer%d", i)
		mustRun(t, cmd("ip", "link", "add", rootName, "type", "veth", "peer", "name", peerName))
		mustRun(t, cmd("ip", "link", "set", peerName, "netns", ns))
		mustRun(t, cmd("ip", "link", "set", rootName, "up"))
		mustRun(t, cmd("ip", "addr", "add", fmt.Sprintf("10.200.%d.1/24", i), "dev", rootName))
		mustRun(t, cmd("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"))
		mustRun(t, cmd("ip", "netns", "exec", ns, "ip", "link", "set", peerName, "up"))
		mustRun(t, cmd("ip", "netns", "exec", ns, "ip", "addr", "add", fmt.Sprintf("10.200.%d.2/24", i), "dev", peerName))
		mustRun(t, cmd("ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", fmt.Sprintf("10.200.%d.1", i)))
		if i > 0 {
			mustRun(t, cmd("ip", "netns", "exec", ns, "ip", "addr", "add", "198.18.0.10/32", "dev", "lo"))
		}
	}
	mustRun(t, cmd("ip", "route", "add", "default", "via", "10.200.1.2", "dev", "wan0"))
	for _, name := range []string{"all", "default", "lan0", "wan0", "wan1"} {
		mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+name+".rp_filter=1"))
	}
	policyPacketServer(t, names[1], "198.18.0.10:43210", "main")
	policyPacketServer(t, names[2], "198.18.0.10:43210", "policy")
	c := policyFixture()
	c.PolicyTables[0].Interface = "wan1"
	c.PolicyTables[0].Gateway = "10.200.2.2"
	c.PolicyRules[0].Source = "10.200.0.0/24"
	c.PolicyRules[0].Destinations = []string{"198.18.0.10/32"}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lan0", "wan1"} {
		if got := strings.TrimSpace(mustRun(t, cmd("sysctl", "-n", "net/ipv4/conf/"+name+"/rp_filter"))); got != "2" {
			t.Fatalf("policy interface %s did not receive loose reverse-path filtering: %s", name, got)
		}
	}
	policyPacketClient(t, names[0], "policy")
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lan0", "wan1"} {
		if got := strings.TrimSpace(mustRun(t, cmd("sysctl", "-n", "net/ipv4/conf/"+name+"/rp_filter"))); got != "1" {
			t.Fatalf("policy rollback did not restore strict filter on %s: %s", name, got)
		}
	}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	// Existing packet marks from another owner must keep the main route.
	mustRun(t, Command{Args: []string{"nft", "-f", "-"}, Input: "table inet nd_policy_test_mark {\n chain setmark { type filter hook prerouting priority -160; policy accept;\n iifname \"lan0\" ip saddr 10.200.0.0/24 meta mark set 0x1234\n }\n}\n"})
	policyPacketClient(t, names[0], "main")
	mustRun(t, cmd("nft", "delete", "table", "inet", "nd_policy_test_mark"))
	policyPacketClient(t, names[0], "policy")
	conn, err := net.DialTimeout("tcp4", "198.18.0.10:43210", 3*time.Second)
	if err != nil {
		t.Fatal("router-originated connection: ", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(b) != "main" {
		t.Fatalf("router-originated traffic changed route: %s, %v", b, err)
	}
	disabled := copyPolicyConfig(e.Current)
	disabled.PolicyRules[0].Disabled = true
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	policyPacketClient(t, names[0], "main")
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	policyPacketClient(t, names[0], "policy")
	if got := mustRun(t, cmd("ip", "route", "show", "default")); !strings.Contains(got, "via 10.200.1.2 dev wan0") {
		t.Fatal("main default changed: ", got)
	}
}

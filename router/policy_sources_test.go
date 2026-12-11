package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func multipleSourceFixture() Config {
	c := policyFixture()
	c.PolicyRules[0].Source = ""
	c.PolicyRules[0].Sources = []string{"10.200.0.0/24", "10.201.0.0/24"}
	return c
}

func TestPolicySourcesCompatibility(t *testing.T) {
	legacy := policyFixture()
	if got := policySources(legacy.PolicyRules[0]); len(got) != 1 || got[0] != "10.42.0.0/24" {
		t.Fatalf("legacy source lost: %v", got)
	}
	if err := validatePolicy(legacy); err != nil {
		t.Fatal("legacy policy rejected: ", err)
	}
	for _, candidate := range []Config{legacy, multipleSourceFixture()} {
		encoded, err := json.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		var restored Config
		if err := json.Unmarshal(encoded, &restored); err != nil {
			t.Fatal(err)
		}
		if err := validatePolicy(restored); err != nil {
			t.Fatal("serialized policy invalid: ", err)
		}
		before, after := policySources(candidate.PolicyRules[0]), policySources(restored.PolicyRules[0])
		if strings.Join(before, ",") != strings.Join(after, ",") {
			t.Fatalf("source list changed after persistence: %v -> %v", before, after)
		}
	}
	c := multipleSourceFixture()
	rules := policyNFT(c)
	for _, want := range []string{"10.200.0.0/24", "10.201.0.0/24", "ip saddr @sources_0", "ip daddr @destinations_0", "type ipv4_addr; flags interval"} {
		if !strings.Contains(rules, want) {
			t.Fatalf("multi-source nft rules missing %q", want)
		}
	}
	if count := strings.Count(rules, "meta mark set"); count != 1 {
		t.Fatalf("multiple sources expanded into %d classification rules", count)
	}
}

func TestPolicySourcesValidation(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"missing", func(c *Config) { c.PolicyRules[0].Sources = nil }},
		{"empty", func(c *Config) { c.PolicyRules[0].Sources = []string{} }},
		{"both representations", func(c *Config) { c.PolicyRules[0].Source = "10.42.0.0/24" }},
		{"empty array and legacy", func(c *Config) { c.PolicyRules[0].Sources = []string{}; c.PolicyRules[0].Source = "10.42.0.0/24" }},
		{"duplicate", func(c *Config) { c.PolicyRules[0].Sources[1] = c.PolicyRules[0].Sources[0] }},
		{"host bits", func(c *Config) { c.PolicyRules[0].Sources[1] = "10.201.0.1/24" }},
		{"IPv6", func(c *Config) { c.PolicyRules[0].Sources[1] = "2001:db8::/32" }},
		{"shared-interface unrestricted", func(c *Config) {
			c.PolicyRules[0].Ingress = c.PolicyTables[0].Interface
			c.PolicyRules[0].Sources[1] = "0.0.0.0/0"
		}},
		{"too many", func(c *Config) { c.PolicyRules[0].Sources = sourceTestPrefixes(8193) }},
		{"total limit", func(c *Config) {
			first := c.PolicyRules[0]
			c.PolicyRules = nil
			for i := 0; i < 5; i++ {
				r := first
				r.Name = fmt.Sprintf("Rule %d", i)
				r.Priority += i
				r.Sources = sourceTestPrefixes(8192)
				c.PolicyRules = append(c.PolicyRules, r)
			}
		}},
	}
	if err := validatePolicy(multipleSourceFixture()); err != nil {
		t.Fatal("valid multi-source rule rejected: ", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := multipleSourceFixture()
			tc.edit(&c)
			if err := validatePolicy(c); err == nil {
				t.Fatal("invalid source list accepted")
			}
		})
	}
	boundary := multipleSourceFixture()
	boundary.PolicyRules[0].Sources = sourceTestPrefixes(8192)
	if err := validatePolicy(boundary); err != nil {
		t.Fatal("source-count boundary rejected: ", err)
	}
}

func sourceTestPrefixes(n int) []string {
	result := make([]string, n)
	for i := range result {
		result[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	return result
}

func TestPolicySourcesPacketHelper(t *testing.T) {
	source := os.Getenv("NATDECK_POLICY_SOURCE_CLIENT")
	if source == "" {
		t.Skip("source-bound packet-test subprocess only")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	conn, err := dialer.Dial("tcp4", "198.18.0.10:43210")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("SOURCE-PACKET-RESULT:" + string(response))
}

func policySourcePacket(t *testing.T, ns, source, want string) {
	t.Helper()
	child := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run", "^TestPolicySourcesPacketHelper$")
	child.Env = append(os.Environ(), "NATDECK_POLICY_SOURCE_CLIENT="+source)
	out, err := child.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SOURCE-PACKET-RESULT:"+want) {
		t.Fatalf("source %s should reach %s: %v, %s", source, want, err, out)
	}
}

func TestKernelPolicyMultipleSources(t *testing.T) {
	e := kernelEngine(t)
	names := []string{fmt.Sprintf("nd-src-%d-client", os.Getpid()), fmt.Sprintf("nd-src-%d-main", os.Getpid()), fmt.Sprintf("nd-src-%d-policy", os.Getpid())}
	for i, ns := range names {
		mustRun(t, cmd("ip", "netns", "add", ns))
		ns := ns
		t.Cleanup(func() { _, _ = execute(cmd("ip", "netns", "del", ns)) })
		rootName, peerName := []string{"lan0", "wan0", "wan1"}[i], fmt.Sprintf("peer%d", i)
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
	for _, subnet := range []int{201, 202} {
		mustRun(t, cmd("ip", "addr", "add", fmt.Sprintf("10.%d.0.1/24", subnet), "dev", "lan0"))
		mustRun(t, cmd("ip", "netns", "exec", names[0], "ip", "addr", "add", fmt.Sprintf("10.%d.0.2/24", subnet), "dev", "peer0"))
	}
	mustRun(t, cmd("ip", "route", "add", "default", "via", "10.200.1.2", "dev", "wan0"))
	for _, name := range []string{"all", "default", "lan0", "wan0", "wan1"} {
		mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+name+".rp_filter=1"))
	}
	policyPacketServer(t, names[1], "198.18.0.10:43210", "main")
	policyPacketServer(t, names[2], "198.18.0.10:43210", "policy")
	c := multipleSourceFixture()
	c.PolicyTables[0].Interface = "wan1"
	c.PolicyTables[0].Gateway = "10.200.2.2"
	c.PolicyRules[0].Destinations = []string{"198.18.0.10/32"}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	policySourcePacket(t, names[0], "10.200.0.2", "policy")
	policySourcePacket(t, names[0], "10.201.0.2", "policy")
	policySourcePacket(t, names[0], "10.202.0.2", "main")
	edited := copyPolicyConfig(e.Current)
	edited.PolicyRules[0].Sources = []string{"10.201.0.0/24"}
	if _, err := e.apply(edited); err != nil {
		t.Fatal(err)
	}
	policySourcePacket(t, names[0], "10.200.0.2", "main")
	policySourcePacket(t, names[0], "10.201.0.2", "policy")
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	policySourcePacket(t, names[0], "10.200.0.2", "policy")
	policySourcePacket(t, names[0], "10.202.0.2", "main")
	if sources := policySources(e.Current.PolicyRules[0]); len(sources) != 2 {
		t.Fatalf("rollback lost saved source list: %v", sources)
	}
	if output := mustRun(t, cmd("ip", "-4", "rule", "show")); strings.Count(output, "lookup 1100") != 1 {
		t.Fatal("multi-source policy expanded routing selectors: ", output)
	}
}

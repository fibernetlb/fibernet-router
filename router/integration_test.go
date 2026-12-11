package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Run only in a newly created, disposable network namespace. The explicit
// environment opt-in prevents ordinary unit tests from changing host networking.
func kernelEngine(t *testing.T) *Engine {
	t.Helper()
	if os.Getenv("NATDECK_ISOLATED_NETNS") != "1" {
		t.Skip("requires an isolated network namespace")
	}
	if os.Geteuid() != 0 {
		t.Fatal("namespace test requires root")
	}
	links, err := execute(cmd("ip", "-j", "link", "show"))
	if err != nil {
		t.Fatal(err)
	}
	// Fresh namespaces have only loopback; never proceed in an existing network.
	if strings.Count(links, `"ifname"`) != 1 || !strings.Contains(links, `"lo"`) {
		t.Fatal("refusing integration test outside a fresh namespace")
	}
	// New network namespaces may inherit the host's forwarding default. Establish
	// the fixture baseline only after proving this is a disposable namespace.
	if _, err := execute(cmd("sysctl", "-w", "net.ipv4.ip_forward=0")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Command{cmd("ip", "link", "set", "lo", "up"), cmd("ip", "link", "add", "eth0", "type", "dummy"), cmd("ip", "link", "set", "eth0", "up")} {
		if _, err := execute(c); err != nil {
			t.Fatal(err)
		}
	}
	return &Engine{Dir: t.TempDir(), Run: execute}
}
func keepForTest(t *testing.T, e *Engine) {
	t.Helper()
	e.Current = e.Pending.Proposed
	if err := e.save("config.json", e.Current); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e.Dir, "pending.json")); err != nil {
		t.Fatal(err)
	}
	e.Pending = nil
}
func fixtureKernelConfig() Config {
	return Config{VLANs: []VLAN{{Name: "eth0.10", Parent: "eth0", ID: 10}}, Addresses: []Address{{Interface: "eth0.10", CIDR: "192.168.20.1/24"}}, Routes: []Route{{Destination: "10.50.0.0/16", Gateway: "192.168.20.2", Interface: "eth0.10", Metric: 100}}}
}
func mustRun(t *testing.T, c Command) string {
	t.Helper()
	out, err := execute(c)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestKernelApplyRollback(t *testing.T) {
	e := kernelEngine(t)
	c := fixtureKernelConfig()
	c.NAT = NAT{Enabled: true, WAN: "eth0", LAN: "eth0", Subnets: []string{"192.168.20.0/24"}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	mustRun(t, cmd("ip", "link", "show", "eth0.10"))
	rules := mustRun(t, cmd("nft", "list", "table", "inet", "natdeck"))
	if !strings.Contains(rules, "masquerade") {
		t.Fatal("NAT missing")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if _, err := execute(cmd("ip", "link", "show", "eth0.10")); err == nil {
		t.Fatal("VLAN not rolled back")
	}
	if _, err := execute(cmd("nft", "list", "table", "inet", "natdeck")); err == nil {
		t.Fatal("NAT table not rolled back")
	}
	if got := strings.TrimSpace(mustRun(t, cmd("sysctl", "-n", "net.ipv4.ip_forward"))); got != "0" {
		t.Fatalf("forwarding not restored: %s", got)
	}
}
func TestKernelRouteReplacement(t *testing.T) {
	e := kernelEngine(t)
	c := fixtureKernelConfig()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c.Routes = append([]Route{}, c.Routes...)
	c.Routes[0].Gateway = "192.168.20.3"
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "route", "show", "exact", "10.50.0.0/16")); !strings.Contains(out, "192.168.20.3") {
		t.Fatal(out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "route", "show", "exact", "10.50.0.0/16")); !strings.Contains(out, "192.168.20.2") {
		t.Fatal(out)
	}
}
func TestKernelVLANDeleteRollback(t *testing.T) {
	e := kernelEngine(t)
	c := fixtureKernelConfig()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if _, err := e.apply(Config{}); err != nil {
		t.Fatal(err)
	}
	if _, err := execute(cmd("ip", "link", "show", "eth0.10")); err == nil {
		t.Fatal("VLAN not deleted")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.10")); !strings.Contains(out, "192.168.20.1/24") {
		t.Fatal(out)
	}
	if out := mustRun(t, cmd("ip", "route", "show", "exact", "10.50.0.0/16")); !strings.Contains(out, "192.168.20.2") {
		t.Fatal(out)
	}
}
func TestKernelBootRestore(t *testing.T) {
	e := kernelEngine(t)
	c := fixtureKernelConfig()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	mustRun(t, cmd("ip", "link", "delete", "eth0.10"))
	restarted := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "route", "show", "exact", "10.50.0.0/16")); !strings.Contains(out, "192.168.20.2") {
		t.Fatal(out)
	}
	// Also ensure restart reconciliation accepts matching objects already present.
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
}
func TestKernelDisableNATRetainsFirewall(t *testing.T) {
	e := kernelEngine(t)
	c := Config{NAT: NAT{Enabled: true, WAN: "eth0", LAN: "eth0", Subnets: []string{"192.168.20.0/24"}}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c.NAT.Enabled = false
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	out := mustRun(t, cmd("nft", "list", "table", "inet", "natdeck"))
	if !strings.Contains(out, "policy drop") || strings.Contains(out, "masquerade") {
		t.Fatal(out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	out = mustRun(t, cmd("nft", "list", "table", "inet", "natdeck"))
	if !strings.Contains(out, "masquerade") {
		t.Fatal(out)
	}
}

func TestKernelVLANLabelsAndAutomaticInterface(t *testing.T) {
	e := kernelEngine(t)
	c := Config{VLANs: []VLAN{{Parent: "eth0", ID: 300, Label: "Subscribers", AutoInterface: true}}, Addresses: []Address{{Interface: "eth0.300", CIDR: "192.168.30.1/24"}}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if e.Current.VLANs[0].Name != "eth0.300" {
		t.Fatal(e.Current.VLANs)
	}
	if out := mustRun(t, cmd("ip", "-d", "link", "show", "dev", "eth0.300")); !strings.Contains(out, "Subscribers") {
		t.Fatal(out)
	}
	c = e.Current
	c.VLANs = append([]VLAN{}, c.VLANs...)
	c.VLANs[0].Label = "Business customers"
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.300")); !strings.Contains(out, "192.168.30.1/24") {
		t.Fatal("label change removed address")
	}
	if out := mustRun(t, cmd("ip", "-d", "link", "show", "dev", "eth0.300")); !strings.Contains(out, "Business customers") {
		t.Fatal(out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-d", "link", "show", "dev", "eth0.300")); !strings.Contains(out, "Subscribers") {
		t.Fatal("old label not restored")
	}
	if _, err := e.apply(Config{}); err != nil {
		t.Fatal(err)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-d", "link", "show", "dev", "eth0.300")); !strings.Contains(out, "Subscribers") {
		t.Fatal("VLAN delete rollback lost its label")
	}
	mustRun(t, cmd("ip", "link", "set", "dev", "eth0.300", "alias", ""))
	restarted := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "-d", "link", "show", "dev", "eth0.300")); !strings.Contains(out, "Subscribers") {
		t.Fatal("boot restore lost VLAN label")
	}
}

func TestKernelVLANEnableDisable(t *testing.T) {
	e := kernelEngine(t)
	c := Config{VLANs: []VLAN{{Parent: "eth0", ID: 400, Label: "Standby", AutoInterface: true, Disabled: true}}, Addresses: []Address{{Interface: "eth0.400", CIDR: "192.168.40.1/24"}}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	assertState := func(up bool) {
		t.Helper()
		out := mustRun(t, cmd("ip", "-j", "link", "show", "dev", "eth0.400"))
		var links []struct {
			Flags []string `json:"flags"`
		}
		if err := json.Unmarshal([]byte(out), &links); err != nil || len(links) != 1 {
			t.Fatal(out)
		}
		actual := false
		for _, flag := range links[0].Flags {
			actual = actual || flag == "UP"
		}
		if actual != up {
			t.Fatalf("up=%v want %v", actual, up)
		}
		if addr := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.400")); !strings.Contains(addr, "192.168.40.1/24") {
			t.Fatal("VLAN address lost")
		}
	}
	assertState(false)
	c = e.Current
	c.VLANs = append([]VLAN{}, c.VLANs...)
	c.VLANs[0].Disabled = false
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	assertState(true)
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	assertState(false)
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	assertState(true)
	c = e.Current
	c.VLANs = append([]VLAN{}, c.VLANs...)
	c.VLANs[0].Disabled = true
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	assertState(false)
	mustRun(t, cmd("ip", "link", "set", "dev", "eth0.400", "up"))
	restarted := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	e = restarted
	assertState(false)
	if _, err := e.apply(Config{}); err != nil {
		t.Fatal(err)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	assertState(false)
}

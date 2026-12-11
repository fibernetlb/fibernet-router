package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dnsFixture() FirewallRule {
	return FirewallRule{Name: "DNS test", Protocol: "udp", DestinationPort: 443, Destinations: []string{"198.18.0.3/32"}, Domains: map[string][]string{"destinations": {"pi.fibernetlb.net"}}, DNSAddresses: map[string][]string{"pi.fibernetlb.net": {"198.18.0.2/32"}}}
}
func TestFirewallDNSValidationAndRendering(t *testing.T) {
	r := dnsFixture()
	if err := validateFirewall(Config{FirewallRules: []FirewallRule{r}}); err != nil {
		t.Fatal(err)
	}
	for _, field := range firewallAddressFields {
		v := dnsFixture()
		v.Domains = map[string][]string{field: {"pi.fibernetlb.net"}}
		if err := validateFirewallDNS(v); err != nil {
			t.Fatal(field, err)
		}
		if !strings.Contains(firewallNFT(Config{FirewallRules: []FirewallRule{v}}), "@"+firewallDNSSetName(v, field)) {
			t.Fatal("hostname not used", field)
		}
		v.DNSAddresses = nil
		if validateFirewallDNS(v) == nil || firewallNFT(Config{FirewallRules: []FirewallRule{v}}) != "" {
			t.Fatal("unresolved rule broadened", field)
		}
		v.Disabled = true
		if err := validateFirewallDNS(v); err != nil {
			t.Fatal("disabled unresolved", err)
		}
	}
	for _, bad := range []string{"https://pi.fibernetlb.net", "*.example.com", "example.com:443", "a..com", "x;drop", "192.0.2.1"} {
		if _, err := canonicalFirewallHostname(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if got, err := canonicalFirewallHostname(" PI.FiberNetLB.NET. "); err != nil || got != "pi.fibernetlb.net" {
		t.Fatal(got, err)
	}
	next := copyFirewallRules([]FirewallRule{r})[0]
	next.DNSAddresses["pi.fibernetlb.net"] = []string{"198.18.0.4/32"}
	if firewallDNSSetName(r, "destinations") != firewallDNSSetName(next, "destinations") {
		t.Fatal("set identity changed")
	}
	wire := firewallDNSSetUpdate(Config{FirewallRules: []FirewallRule{r}}, Config{FirewallRules: []FirewallRule{next}})
	if !strings.Contains(wire, "flush set inet natdeck_guard fw_dns_") || !strings.Contains(wire, "198.18.0.3/32, 198.18.0.4/32") || strings.Contains(wire, "delete table") {
		t.Fatal(wire)
	}
	if firewallNFT(Config{FirewallRules: []FirewallRule{r}}) != firewallNFT(Config{FirewallRules: []FirewallRule{next}}) {
		t.Fatal("refresh changed rule/counter")
	}
}
func dnsTestManager(t *testing.T) (*firewallDNSManager, *Engine) {
	t.Helper()
	e := &Engine{Dir: t.TempDir(), Current: Config{FirewallRules: []FirewallRule{dnsFixture()}}}
	e.Run = func(Command) (string, error) {
		return `{"nftables":[{"table":{"family":"inet","name":"natdeck_guard","comment":"Managed by Natdeck forwarding guards"}}]}`, nil
	}
	m := &firewallDNSManager{server: &Server{Engine: e}, records: map[string]firewallDNSRecord{}, path: filepath.Join(e.Dir, "dns-status.json")}
	return m, e
}
func TestFirewallDNSResolveCacheFailureAndBounds(t *testing.T) {
	m, _ := dnsTestManager(t)
	calls := 0
	m.lookup = func(context.Context, string) ([]string, error) { calls++; return []string{"198.18.0.2/32"}, nil }
	rows, err := m.resolve(context.Background(), []string{"pi.fibernetlb.net", "pi.fibernetlb.net"}, false)
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	if _, err = m.resolve(context.Background(), []string{"pi.fibernetlb.net"}, false); err != nil || calls != 1 {
		t.Fatal("cache", err, calls)
	}
	m.lookup = func(context.Context, string) ([]string, error) { return nil, errors.New("NXDOMAIN") }
	failed, err := m.resolve(context.Background(), []string{"pi.fibernetlb.net"}, true)
	if err != nil || failed["pi.fibernetlb.net"].Error == "" || !same(rows["pi.fibernetlb.net"].Addresses, failed["pi.fibernetlb.net"].Addresses) {
		t.Fatal("last-good lost", err, failed)
	}
	if _, err = m.resolve(context.Background(), make([]string, 129), false); err == nil {
		t.Fatal("unbounded batch")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = m.resolve(ctx, []string{"pi.fibernetlb.net"}, false); err == nil && ctx.Err() == nil {
		t.Fatal("cancellation ignored")
	}
}
func TestFirewallDNSCommitGuardsAndRollback(t *testing.T) {
	records := map[string]firewallDNSRecord{"pi.fibernetlb.net": {Addresses: []string{"198.18.0.4/32"}, LastSuccess: time.Now()}}
	for _, scenario := range []string{"pending", "concurrent", "native-failure", "disk-failure", "success", "lookup-failure"} {
		t.Run(scenario, func(t *testing.T) {
			m, e := dnsTestManager(t)
			original := copyFirewallRules(e.Current.FirewallRules)
			native := []string{}
			m.apply = func(_ context.Context, wire string) error {
				native = append(native, wire)
				if scenario == "native-failure" {
					return errors.New("native error")
				}
				return nil
			}
			switch scenario {
			case "pending":
				e.Pending = &Journal{}
			case "concurrent":
				e.Current.FirewallRules[0].Name = "User changed"
			case "disk-failure":
				if err := os.WriteFile(filepath.Join(e.Dir, "blocked"), []byte("file"), 0600); err != nil {
					t.Fatal(err)
				}
				e.Dir = filepath.Join(e.Dir, "blocked")
			case "lookup-failure":
				records = map[string]firewallDNSRecord{"pi.fibernetlb.net": {Error: "lookup failed"}}
			}
			before := e.Current
			err := m.commit(context.Background(), original, records)
			if scenario == "success" {
				if err != nil || len(native) != 1 || e.Current.FirewallRules[0].DNSAddresses["pi.fibernetlb.net"][0] != "198.18.0.4/32" {
					t.Fatal(err, native)
				}
				return
			}
			if scenario != "lookup-failure" && err == nil {
				t.Fatal("expected guarded failure")
			}
			if !same(before, e.Current) {
				t.Fatal("config changed on failure")
			}
			if (scenario == "pending" || scenario == "concurrent" || scenario == "lookup-failure") && len(native) != 0 {
				t.Fatal("unexpected native write")
			}
			if scenario == "disk-failure" && (len(native) != 2 || !strings.Contains(native[1], "198.18.0.2/32")) {
				t.Fatal("set rollback missing", native)
			}
		})
	}
}

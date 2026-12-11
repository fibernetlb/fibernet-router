package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func instanceFixture() BGP {
	b := advancedBGPFixture().BGP
	b.DefaultDisabled = true
	b.Instances = []BGPInstance{{Name: "provider", ASN: 65001, RouterID: "198.51.100.77", VRF: "blue", Networks: []string{"198.51.100.0/24"}}}
	b.Neighbors[0].Instance = "provider"
	b.Neighbors[0].ExportRules = []BGPExportRule{{Prefix: "198.51.100.0/24", Communities: []string{"42020:101"}}}
	return b
}

func TestBGPInstanceValidation(t *testing.T) {
	if err := validateBGP(instanceFixture()); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		edit func(*BGP)
	}{
		{"shared main", func(b *BGP) { b.DefaultDisabled = false; b.Instances[0].VRF = "" }},
		{"shared vrf", func(b *BGP) { v := b.Instances[0]; v.Name = "other"; b.Instances = append(b.Instances, v) }},
		{"unknown reference", func(b *BGP) { b.Neighbors[0].Instance = "missing" }},
		{"duplicate peer", func(b *BGP) { b.Neighbors = append(b.Neighbors, b.Neighbors[0]) }},
		{"community overflow", func(b *BGP) { b.Neighbors[0].ExportRules[0].Communities = []string{"65536:1"} }},
		{"community injection", func(b *BGP) { b.Neighbors[0].ExportRules[0].Communities = []string{"1:1\nexit"} }},
		{"unlisted export", func(b *BGP) { b.Neighbors[0].ExportRules[0].Prefix = "203.0.113.0/24" }},
		{"ambiguous import", func(b *BGP) { b.Neighbors[0].ImportMode = "all" }},
		{"ambiguous limit", func(b *BGP) { b.Neighbors[0].UnlimitedPrefixes = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := instanceFixture()
			tc.edit(&b)
			if validateBGP(b) == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	b := instanceFixture()
	b.Enabled = false
	b.DefaultDisabled = false
	b.Instances[0].VRF = ""
	if err := validateBGP(b); err != nil {
		t.Fatalf("disabled shared-main staging rejected: %v", err)
	}
}

func TestBGPInstanceRenderAndSecretScope(t *testing.T) {
	b := instanceFixture()
	b.Neighbors[0].ImportMode = "all"
	b.Neighbors[0].Import = nil
	b.Neighbors[0].UnlimitedPrefixes = true
	b.Neighbors[0].MaxPrefixes = 0
	out := frrRules(b)
	for _, want := range []string{"router bgp 65001 vrf blue", "bgp router-id 198.51.100.77", "set community 42020:101", "send-community standard", "ip prefix-list NDI-0-0-IN seq 1 permit 0.0.0.0/0 le 32", "route-map NDI-0-0-EXPORT deny 10010"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(out, "maximum-prefix") || strings.Contains(out, "router bgp 65001\n") {
		t.Fatal("unexpected default instance or prefix limit")
	}
	old := Config{BGP: b}
	next := publicConfig(old)
	next.BGP.Neighbors[0].Instance = "other"
	resolved, err := resolveBGPSecrets(next, old)
	if err != nil || resolved.BGP.Neighbors[0].Password != "" {
		t.Fatal("password crossed instance boundary", err)
	}
	next = publicConfig(old)
	resolved, err = resolveBGPSecrets(next, old)
	if err != nil || resolved.BGP.Neighbors[0].Password != syntheticBGPSecret {
		t.Fatal("same-instance password lost", err)
	}
	b.Instances[0].Disabled = true
	if strings.Contains(frrRules(b), "router bgp") {
		t.Fatal("disabled instance rendered")
	}
}

func TestKernelBGPVRFContext(t *testing.T) {
	e := kernelEngine(t)
	b := instanceFixture()
	if e.validateBGPContexts(b) == nil {
		t.Fatal("missing VRF accepted")
	}
	mustRun(t, cmd("ip", "link", "add", "blue", "type", "vrf", "table", "1001"))
	mustRun(t, cmd("ip", "link", "set", "blue", "up"))
	if err := e.validateBGPContexts(b); err != nil {
		t.Fatal(err)
	}
	b.Instances[0].VRF = "eth0"
	if e.validateBGPContexts(b) == nil {
		t.Fatal("ordinary interface accepted as VRF")
	}
}

// Optional artifact output is consumed only by disposable FRR integration tests.
func TestBGPInstanceFRRFixture(t *testing.T) {
	dir := os.Getenv("NATDECK_BGP_FIXTURE_DIR")
	if dir == "" {
		t.Skip("fixture generation not requested")
	}
	b := instanceFixture()
	b.Instances[0].NoNetworkImportCheck = true
	b.Neighbors[0].Password = ""
	b.Neighbors[0].UpdateSource = ""
	b.Neighbors[0].EBGPMultihop = 0
	b.Neighbors[0].Address = "192.0.2.2"
	b.Instances[0].Networks = append(b.Instances[0].Networks, "198.51.101.0/24", "198.51.102.0/24")
	b.Neighbors[0].Export = append(b.Neighbors[0].Export, "198.51.101.0/24")
	if err := os.WriteFile(filepath.Join(dir, "candidate.conf"), []byte(frrRules(b, true)), 0600); err != nil {
		t.Fatal(err)
	}
}

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDualVRFFRRFixture(t *testing.T) {
	dir := os.Getenv("NATDECK_DUAL_VRF_FIXTURE")
	if dir == "" {
		t.Skip("isolated FRR lab only")
	}
	b := BGP{Enabled: true, DefaultDisabled: true, Instances: []BGPInstance{{Name: "CDN", ASN: 209654, RouterID: "10.103.64.128", Networks: []string{"198.51.100.0/24"}, NoNetworkImportCheck: true}}, Neighbors: []Neighbor{{Instance: "CDN", Address: "192.0.2.2", RemoteAS: 43019, ImportMode: "all", UnlimitedPrefixes: true, Export: []string{"198.51.100.0/24"}}}}
	if err := validateBGP(b); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.conf"), []byte(frrRules(b, true)), 0644); err != nil {
		t.Fatal(err)
	}
	b.Instances = append(b.Instances, BGPInstance{Name: "OGERO", ASN: 209654, RouterID: "95.214.215.255", VRF: "blue", Networks: []string{"198.51.100.0/24"}})
	b.Neighbors = append(b.Neighbors, Neighbor{Instance: "OGERO", Address: "192.0.2.6", RemoteAS: 42020, ImportMode: "all", UnlimitedPrefixes: true, Export: []string{"198.51.100.0/24"}})
	if err := validateBGP(b); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dual.conf"), []byte(frrRules(b, true)), 0644); err != nil {
		t.Fatal(err)
	}
}

func copyVRFConfig(c Config) Config {
	b, _ := json.Marshal(c)
	var next Config
	_ = json.Unmarshal(b, &next)
	return next
}

func vrfFixture() Config {
	return Config{VRFs: []VRF{{Name: "vrf-ogero", Table: 1101}}, VLANs: []VLAN{{Name: "eth0.10", Parent: "eth0", ID: 10}, {Name: "eth0.20", Parent: "eth0", ID: 20, VRF: "vrf-ogero"}}, Addresses: []Address{{Interface: "eth0.10", CIDR: "10.10.0.1/30"}, {Interface: "eth0.20", CIDR: "192.0.2.1/30"}}, Routes: []Route{{Destination: "198.51.100.0/24", Gateway: "10.10.0.2", Interface: "eth0.10", Metric: 100}}, VRFClients: []VRFClientPolicy{{Name: "Internet", VRF: "vrf-ogero", Ingress: "eth0.10", Gateway: "10.10.0.2", Sources: []string{"198.51.100.0/24"}, Priority: 11000}}}
}

func TestVRFValidation(t *testing.T) {
	c := vrfFixture()
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	c.PolicyTables = []PolicyTable{{ID: 1101}}
	if validateVRFs(c) == nil {
		t.Fatal("table collision accepted")
	}
	c.PolicyTables = nil
	c.VRFClients = append(c.VRFClients, VRFClientPolicy{Name: "Other", VRF: "vrf-ogero", Ingress: "eth0.10", Gateway: "10.10.0.2", Sources: []string{"198.51.100.128/25"}, Priority: 12000})
	if err := validateVRFClients(c); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatal(err)
	}
	c = vrfFixture()
	c.VLANs[0].VRF = "vrf-ogero"
	if validateVRFs(c) == nil {
		t.Fatal("wrong static route context accepted")
	}
	c = vrfFixture()
	c.NAT.FlowOffload = true
	if validateVRFClients(c) == nil {
		t.Fatal("offload accepted")
	}
}

func TestKernelVRFClientLifecycle(t *testing.T) {
	e := kernelEngine(t)
	c := vrfFixture()
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(c)
	if out := mustRun(t, cmd("ip", "-j", "link", "show", "dev", "eth0.20")); !strings.Contains(out, `"master":"vrf-ogero"`) {
		t.Fatal(out)
	}
	if out := mustRun(t, cmd("ip", "route", "show", "table", "1101", "proto", "244")); !strings.Contains(out, "198.51.100.0/24") {
		t.Fatal(out)
	}
	if p, err := e.plan(c); err != nil || len(p.Steps) != 0 {
		t.Fatalf("idempotent plan %+v %v", p.Steps, err)
	}
	c.VRFClients[0].SteeringEnabled = true
	if _, err := e.plan(c); err == nil {
		t.Fatal("enabled without learned default")
	}
	mustRun(t, cmd("ip", "route", "add", "table", "1101", "default", "via", "192.0.2.2", "proto", "186", "metric", "20"))
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(c)
	if p, err := e.plan(c); err != nil || len(p.Steps) != 0 {
		t.Fatalf("rule JSON reconciliation %+v %v", p.Steps, err)
	}
	c.VRFClients[0].SteeringEnabled = false
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "rule", "show")); strings.Contains(out, "11001:") {
		t.Fatal(out)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "rule", "show")); !strings.Contains(out, "11001:") {
		t.Fatal(out)
	}
	// Simulate boot: managed links and their routes disappear; preserve only saved metadata.
	mustRun(t, cmd("ip", "rule", "del", "priority", "11001"))
	mustRun(t, cmd("ip", "rule", "del", "priority", "11000"))
	mustRun(t, cmd("ip", "link", "del", "eth0.20"))
	mustRun(t, cmd("ip", "link", "del", "eth0.10"))
	mustRun(t, cmd("ip", "route", "flush", "table", "1101"))
	mustRun(t, cmd("ip", "link", "del", "vrf-ogero"))
	restarted := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal("second restore", err)
	}
	if out := mustRun(t, cmd("ip", "rule", "show")); strings.Count(out, "11001:") != 1 {
		t.Fatal(out)
	}
}

func TestKernelVRFMigrationRollback(t *testing.T) {
	e := kernelEngine(t)
	c := Config{VLANs: []VLAN{{Name: "eth0.20", Parent: "eth0", ID: 20}}, Addresses: []Address{{Interface: "eth0.20", CIDR: "192.0.2.1/30"}}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(c)
	c.VRFs = []VRF{{Name: "vrf-ogero", Table: 1101}}
	c.VLANs[0].VRF = "vrf-ogero"
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if _, err := execute(cmd("ip", "link", "show", "vrf-ogero")); err == nil {
		t.Fatal("VRF survived rollback")
	}
	if out := mustRun(t, cmd("ip", "route", "show", "table", "main")); !strings.Contains(out, "192.0.2.0/30") {
		t.Fatal(out)
	}
}

func TestKernelVRFOwnershipAndBarrier(t *testing.T) {
	e := kernelEngine(t)
	c := Config{VRFs: []VRF{{Name: "vrf-ogero", Table: 1101}}}
	mustRun(t, cmd("ip", "link", "add", "vrf-ogero", "type", "vrf", "table", "1101"))
	if _, err := e.plan(c); err == nil {
		t.Fatal("adopted unmanaged VRF")
	}
	mustRun(t, cmd("ip", "link", "del", "vrf-ogero"))
	mustRun(t, cmd("ip", "route", "add", "table", "1101", "203.0.113.0/24", "dev", "eth0"))
	if _, err := e.plan(c); err == nil {
		t.Fatal("adopted occupied table")
	}
	mustRun(t, cmd("ip", "route", "flush", "table", "1101"))
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	mustRun(t, vrfDefault("del", c.VRFs[0]))
	mustRun(t, cmd("ip", "link", "set", "vrf-ogero", "down"))
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if out := mustRun(t, cmd("ip", "route", "show", "table", "1101")); !strings.Contains(out, "unreachable default") {
		t.Fatal(out)
	}
	if _, err := e.apply(Config{}); err != nil {
		t.Fatal(err)
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(t, cmd("ip", "route", "show", "table", "1101")); !strings.Contains(out, "unreachable default") {
		t.Fatal(out)
	}
}

func TestPrepareVRFReview(t *testing.T) {
	dir := os.Getenv("NATDECK_VRF_REVIEW_DIR")
	if dir == "" {
		t.Skip("explicit read-only production plan opt-in required")
	}
	var current, proposed Config
	for path, target := range map[string]*Config{"/var/lib/natdeck/config.json": &current, filepath.Join(dir, "config.prepared.json"): &proposed} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, target); err != nil {
			t.Fatal(err)
		}
	}
	e := &Engine{Dir: "/var/lib/natdeck", Current: current, Run: execute, ManageFRR: true}
	p, err := e.plan(proposed)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(publicPlan(p), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "plan.public.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	data, err = json.MarshalIndent(publicConfig(proposed), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "config.public.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("Prepared read-only plan: %d steps", len(p.Steps))
}

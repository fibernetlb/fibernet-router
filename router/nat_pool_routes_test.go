package main

import (
	"strings"
	"testing"
)

func TestNATPoolRouteValidationAndCommand(t *testing.T) {
	c := Config{Routes: []Route{{Type: "blackhole", Destination: "203.0.113.0/24", Metric: 32760}}}
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Route){func(r *Route) { r.Gateway = "192.0.2.1" }, func(r *Route) { r.Interface = "eth0" }, func(r *Route) { r.Type = "throw" }} {
		bad := copyVRFConfig(c)
		change(&bad.Routes[0])
		if validate(bad) == nil {
			t.Fatal("invalid discard route accepted")
		}
	}
	cmd := routeCommand("add", c.Routes[0])
	if strings.Join(cmd.Args, " ") != "ip route add blackhole 203.0.113.0/24 metric 32760 proto 242" {
		t.Fatal(cmd)
	}
}
func TestProviderDefaultDeletionProtectsNAT(t *testing.T) {
	c := vrfFixture()
	c.VRFClients[0].DefaultGateway = "192.0.2.2"
	c.VRFClients[0].DefaultInterface = "eth0.20"
	c.SourceNATRules = []SourceNATRule{{Name: "Provider NAT", Sources: c.VRFClients[0].Sources, PublicIP: "203.0.113.100", Ingress: "eth0.10", Egress: []string{"eth0.20"}, RoutingVRF: c.VRFs[0].Name, RoutingPriority: 5, Destinations: []string{"0.0.0.0/0"}}}
	e := &Engine{Current: c}
	next := copyVRFConfig(c)
	next.VRFClients = nil
	if err := e.protectProviderDefaults(next); err == nil || !strings.Contains(err.Error(), "Static Routes") {
		t.Fatal("dependent provider default deletion not protected", err)
	}
	next.Routes = append(next.Routes, Route{VRF: c.VRFs[0].Name, Destination: "0.0.0.0/0", Gateway: "192.0.2.2", Interface: "eth0.20", Metric: 90})
	if err := validate(next); err != nil {
		t.Fatal("independent VRF default rejected", err)
	}
	if err := e.protectProviderDefaults(next); err != nil {
		t.Fatal("safe default migration rejected", err)
	}
}
func TestKernelNATPoolDiscardPreservesExistingAndFreshNAT(t *testing.T) {
	e := kernelEngine(t)
	for _, n := range []string{"wan", "lan"} {
		mustRun(t, cmd("ip", "link", "add", n, "type", "veth", "peer", "name", n+"-peer"))
		for _, name := range []string{n, n + "-peer"} {
			mustRun(t, cmd("ip", "link", "set", name, "up"))
			mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+name+".forwarding=0"))
		}
	}
	c := Config{VRFs: []VRF{{Name: "vrf-isp", Table: 1101}}, Interfaces: []InterfaceState{{Name: "wan", VRF: "vrf-isp"}}, Addresses: []Address{{Interface: "wan", CIDR: "198.18.0.1/24"}, {Interface: "lan", CIDR: "192.0.2.1/24"}}, Routes: []Route{{Destination: "203.0.113.0/24", Gateway: "192.0.2.2", Interface: "lan", Metric: 100}, {VRF: "vrf-isp", Destination: "0.0.0.0/0", Gateway: "198.18.0.2", Interface: "wan", Metric: 90}}, VRFClients: []VRFClientPolicy{{Name: "Old public return", VRF: "vrf-isp", Ingress: "lan", Gateway: "192.0.2.2", Sources: []string{"203.0.113.0/24"}, Priority: 11000, DefaultGateway: "198.18.0.2", DefaultInterface: "wan"}}, SourceNATRules: []SourceNATRule{{Name: "Private clients", Sources: []string{"192.0.2.0/24"}, PublicIP: "203.0.113.100", Ingress: "lan", Egress: []string{"wan"}, RoutingVRF: "vrf-isp", RoutingPriority: 5, Destinations: []string{"0.0.0.0/0"}}}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	for _, n := range []string{"wan-peer", "lan-peer"} {
		mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+n+".forwarding=0"))
	}
	script := strings.Split(destinationNATPacketScript, "with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as wan")[0]
	script = "import sys\n" + strings.ReplaceAll(script, "if src=='198.18.0.2'", "if src=='192.0.2.2'") + natPoolPacketExchange
	exchange := func(phase string) { t.Helper(); mustRun(t, Command{Args: []string{"python3", "-c", script, phase}}) }
	exchange("initial")
	c.Routes = append(c.Routes, Route{Type: "blackhole", Destination: "203.0.113.0/24", Metric: 32760}, Route{Type: "blackhole", VRF: "vrf-isp", Destination: "203.0.113.0/24", Metric: 32760})
	if _, err := e.apply(c); err != nil {
		t.Fatal("stage discard routes", err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	exchange("established")
	c.Routes = c.Routes[1:]
	c.VRFClients = nil
	if _, err := e.apply(c); err != nil {
		t.Fatal("retire public return routes", err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	exchange("established")
	exchange("fresh")
	if out := mustRun(t, cmd("ip", "-4", "route", "show", "table", "1101", "exact", "203.0.113.0/24")); !strings.Contains(out, "blackhole") || strings.Contains(out, "192.0.2.2") {
		t.Fatal(out)
	}
	mustRun(t, routeCommand("del", c.Routes[2]))
	restart := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restart.restoreManaged(); err != nil {
		t.Fatal("restore missing discard", err)
	}
	if out := mustRun(t, cmd("ip", "-4", "route", "show", "table", "1101", "exact", "203.0.113.0/24")); !strings.Contains(out, "blackhole") {
		t.Fatal(out)
	}
	exchange("established")
	if _, err := e.plan(c); err != nil {
		t.Fatal("route ownership", err)
	}
}

const natPoolPacketExchange = `
phase=sys.argv[1]
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as wan,socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as lan:
 wan.bind(('wan-peer',0));lan.bind(('lan-peer',0))
 if phase in ('initial','fresh'):
  for proto,sp in [(6,42000 if phase=='initial' else 42002),(17,42001 if phase=='initial' else 42003)]:
   send('lan','192.0.2.2','198.18.0.2',sp,443,proto);receive(wan,'203.0.113.100','198.18.0.2',sp,443,proto)
   send('wan','198.18.0.2','203.0.113.100',443,sp,proto,18);receive(lan,'198.18.0.2','192.0.2.2',443,sp,proto)
 else:
  send('lan','192.0.2.2','198.18.0.2',42000,443,6,16);receive(wan,'203.0.113.100','198.18.0.2',42000,443,6)
  send('wan','198.18.0.2','203.0.113.100',443,42000,6,16);receive(lan,'198.18.0.2','192.0.2.2',443,42000,6)
print('PASS: '+phase+' TCP/UDP NAT across NAT-pool route migration')
`

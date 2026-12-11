package main

import (
	"strings"
	"testing"
)

func TestKernelSourceNATCIDRPoolRepliesAndPersistence(t *testing.T) {
	e := kernelEngine(t)
	for _, n := range []string{"wan", "lan"} {
		mustRun(t, cmd("ip", "link", "add", n, "type", "veth", "peer", "name", n+"-peer"))
		for _, name := range []string{n, n + "-peer"} {
			mustRun(t, cmd("ip", "link", "set", name, "up"))
			mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+name+".forwarding=0"))
		}
	}
	c := Config{VRFs: []VRF{{Name: "vrf-isp", Table: 1101}}, Interfaces: []InterfaceState{{Name: "wan", VRF: "vrf-isp"}}, Addresses: []Address{{Interface: "wan", CIDR: "198.18.0.1/24"}, {Interface: "lan", CIDR: "192.0.2.1/24"}}, Routes: []Route{{Destination: "203.0.113.0/24", Gateway: "192.0.2.2", Interface: "lan", Metric: 100}, {VRF: "vrf-isp", Destination: "0.0.0.0/0", Gateway: "198.18.0.2", Interface: "wan", Metric: 90}}, VRFClients: []VRFClientPolicy{{Name: "Old public return", VRF: "vrf-isp", Ingress: "lan", Gateway: "192.0.2.2", Sources: []string{"203.0.113.0/24"}, Priority: 11000, DefaultGateway: "198.18.0.2", DefaultInterface: "wan"}}, SourceNATRules: []SourceNATRule{{Name: "Private clients", Sources: []string{"192.0.2.0/24"}, PublicIP: "203.0.113.128/26", Ingress: "lan", Egress: []string{"wan"}, RoutingVRF: "vrf-isp", RoutingPriority: 5, Destinations: []string{"0.0.0.0/0"}}}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	for _, n := range []string{"wan-peer", "lan-peer"} {
		mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+n+".forwarding=0"))
	}
	script := strings.Split(destinationNATPacketScript, "with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as wan")[0]
	script = "import sys\n" + strings.ReplaceAll(script, "if src=='198.18.0.2'", "if src=='192.0.2.2'") + sourceNATCIDRPacketExchange
	exchange := func(phase string) {
		t.Helper()
		mustRun(t, Command{Args: []string{"python3", "-c", script, phase, e.Dir + "/pool-bindings.json"}})
	}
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

const sourceNATCIDRPacketExchange = `
import json,ipaddress
phase=sys.argv[1];bindings=P(sys.argv[2])
def receivePool(s,sp,proto):
 end=time.monotonic()+2
 while time.monotonic()<end:
  if not select.select([s],[],[],.1)[0]:continue
  raw=s.recv(65536)
  if len(raw)<42 or raw[12:14]!=b'\x08\x00':continue
  ip=raw[14:];n=(ip[0]&15)*4
  source=socket.inet_ntoa(ip[12:16]);dest=socket.inet_ntoa(ip[16:20])
  if ip[9]==proto and dest=='198.18.0.2' and struct.unpack('!H',ip[n+2:n+4])[0]==443:
   assert ipaddress.ip_address(source)in ipaddress.ip_network('203.0.113.128/26'),source
   return source,struct.unpack('!H',ip[n:n+2])[0]
 raise AssertionError('No pool-translated packet')
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))as wan,socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))as lan:
 wan.bind(('wan-peer',0));lan.bind(('lan-peer',0))
 if phase in ('initial','fresh'):
  for proto,sp in [(6,42000 if phase=='initial'else 42002),(17,42001 if phase=='initial'else 42003)]:
   send('lan','192.0.2.2','198.18.0.2',sp,443,proto);public,port=receivePool(wan,sp,proto)
   send('wan','198.18.0.2',public,443,port,proto,18);receive(lan,'198.18.0.2','192.0.2.2',443,sp,proto)
   if proto==6 and phase=='initial':bindings.write_text(json.dumps([public,port]))
 else:
  public,port=json.loads(bindings.read_text())
  send('lan','192.0.2.2','198.18.0.2',42000,443,6,16);receive(wan,public,'198.18.0.2',port,443,6)
  send('wan','198.18.0.2',public,443,port,6,16);receive(lan,'198.18.0.2','192.0.2.2',443,42000,6)
print('PASS: '+phase+' TCP/UDP CIDR pool, reverse NAT and stable connection binding')
`

package main

import (
	"strings"
	"testing"
)

func TestSourceNATAnyIngressValidationAndScope(t *testing.T) {
	c := sourceNATFixture()
	r := &c.SourceNATRules[0]
	r.AnyIngress = true
	r.Ingress = ""
	if err := validateSourceNAT(c); err != nil {
		t.Fatal(err)
	}
	nft := sourceNATNFT(c)
	if !strings.Contains(nft, "meta iif != 0 ip saddr") || strings.Contains(nft, `iifname ""`) {
		t.Fatal(nft)
	}
	for _, mutate := range []func(*SourceNATRule){func(r *SourceNATRule) { r.Ingress = "lan0" }, func(r *SourceNATRule) { r.RoutingVRF = "vrf-test" }, func(r *SourceNATRule) { r.NextHop = "192.0.2.1" }} {
		bad := copyVRFConfig(c)
		mutate(&bad.SourceNATRules[0])
		if validateSourceNAT(bad) == nil {
			t.Fatal("invalid any-ingress combined rule accepted")
		}
	}
	c.Interfaces = []InterfaceState{{Name: "wan0", Disabled: true}, {Name: "wan1", Disabled: true}}
	if strings.Contains(sourceNATNFT(c), "snat to") {
		t.Fatal("disabled egress rendered")
	}
}
func TestSourceNATAnyIngressCleanupMatchesAndAmbiguity(t *testing.T) {
	a := sourceNATFixture()
	a.SourceNATRules[0].AnyIngress = true
	a.SourceNATRules[0].Ingress = ""
	a.SourceNATRules[0].Egress = []string{"wan0"}
	b := copyVRFConfig(a)
	b.SourceNATRules[0].PublicIP = "95.214.212.128/26"
	f := natFlow("100.108.184.3", "1.1.1.1", "95.214.212.100")
	check := func(old, next Config, want, amb bool) {
		t.Helper()
		x, y := compileNATCleanup(old), compileNATCleanup(next)
		r, s := natCleanupNeeded(x, y, f)
		u, v := newNATCleanupMatcher(x, y, nil, false, false).needed(f)
		if r != want || s != amb || u != r || v != s {
			t.Fatal(r, s, u, v)
		}
	}
	check(a, b, true, false)
	check(a, a, false, false)
	specific := b.SourceNATRules[0]
	specific.AnyIngress = false
	specific.Ingress = "lan0"
	specific.Name = "Specific ingress"
	b.SourceNATRules = append([]SourceNATRule{specific}, a.SourceNATRules...)
	check(a, b, false, true)
	resolved, err := resolveTorchNAT(a, torchRequest{Interface: "newlan", Address: "100.108.184.3", IncludeNAT: true})
	if err != nil || len(resolved.NATMappings) != 1 || resolved.InterfaceRole != "client" {
		t.Fatal(resolved, err)
	}
	resolved, err = resolveTorchNAT(a, torchRequest{Interface: "wan0", Address: "100.108.184.3", IncludeNAT: true})
	if err != nil || resolved.InterfaceRole != "internet" {
		t.Fatal(resolved, err)
	}
}
func TestKernelSourceNATAnyIngressForwardedOnly(t *testing.T) {
	e := kernelEngine(t)
	for _, n := range []string{"lan", "lan2", "wan"} {
		mustRun(t, cmd("ip", "link", "add", n, "type", "veth", "peer", "name", n+"-peer"))
		for _, v := range []string{n, n + "-peer"} {
			mustRun(t, cmd("ip", "link", "set", v, "up"))
			mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+v+".forwarding=0"))
		}
	}
	c := Config{Addresses: []Address{{Interface: "lan", CIDR: "192.0.2.1/24"}, {Interface: "lan2", CIDR: "192.0.3.1/24"}, {Interface: "wan", CIDR: "198.18.0.1/24"}}, SourceNATRules: []SourceNATRule{{Name: "IX forwarded NAT", AnyIngress: true, Sources: []string{"192.0.2.0/24", "192.0.3.0/24"}, Egress: []string{"wan"}, PublicIP: "203.0.113.128/26"}}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	for _, n := range []string{"lan-peer", "lan2-peer", "wan-peer"} {
		mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+n+".forwarding=0"))
	}
	prefix := strings.Split(destinationNATPacketScript, "with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as wan")[0]
	prefix = strings.Replace(prefix, "('lan','192.0.2.2')", "('lan','192.0.2.2'),('lan2','192.0.3.2')", 1)
	mustRun(t, Command{Args: []string{"python3", "-c", prefix + sourceNATAnyIngressPackets}})
}

const sourceNATAnyIngressPackets = `
import ipaddress
def poolReply(s,port,proto):
 end=time.monotonic()+2
 while time.monotonic()<end:
  if not select.select([s],[],[],.1)[0]:continue
  packet=s.recv(65536)
  if len(packet)<42 or packet[12:14]!=b'\x08\x00':continue
  ip=packet[14:];n=(ip[0]&15)*4
  if ip[9]!=proto or socket.inet_ntoa(ip[16:20])!='198.18.0.2' or struct.unpack('!HH',ip[n:n+4])!=(port,443):continue
  public=socket.inet_ntoa(ip[12:16]);assert ipaddress.ip_address(public)in ipaddress.ip_network('203.0.113.128/26');return public
 raise AssertionError('No translated forwarded packet')
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))as wan,socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))as lan,socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))as lan2:
 wan.bind(('wan-peer',0));lan.bind(('lan-peer',0));lan2.bind(('lan2-peer',0))
 for iface,source,capture,base in [('lan','192.0.2.2',lan,42000),('lan2','192.0.3.2',lan2,43000)]:
  for proto,port in [(6,base),(17,base+1)]:
   send(iface,source,'198.18.0.2',port,443,proto);public=poolReply(wan,port,proto)
   send('wan','198.18.0.2',public,443,port,proto,18);receive(capture,'198.18.0.2',source,443,port,proto)
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM)as local:
  local.bind(('192.0.2.1',44000));local.sendto(b'control-plane',('198.18.0.2',443));receive(wan,'192.0.2.1','198.18.0.2',44000,443,17)
 send('lan','192.0.2.2','192.0.3.2',45000,443,17);receive(lan2,'192.0.2.2','192.0.3.2',45000,443,17)
print('PASS: two client ingresses TCP/UDP pool NAT; reverse NAT; local control plane bypass; other-egress bypass')
`

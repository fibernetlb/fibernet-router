package main

import (
	"fmt"
	"testing"
)

func TestKernelDestinationNATTCPUDPWithVRFAndPolicy(t *testing.T) {
	destinationNATPacketFixture(t, false, false)
}
func TestKernelDestinationNATLegacyFirewall(t *testing.T) {
	destinationNATPacketFixture(t, true, false)
}
func TestKernelDestinationNATAnyInterfaceWithVRFAndPolicy(t *testing.T) {
	destinationNATPacketFixture(t, false, true)
}
func destinationNATPacketFixture(t *testing.T, legacy, anyInterface bool) {
	e := kernelEngine(t)
	for _, n := range []string{"wan", "lan"} {
		mustRun(t, cmd("ip", "link", "add", n, "type", "veth", "peer", "name", n+"-peer"))
		mustRun(t, cmd("ip", "link", "set", n, "up"))
		mustRun(t, cmd("ip", "link", "set", n+"-peer", "up"))
	}
	c := destinationNATFixture()
	c.VRFs = []VRF{{Name: "vrf-isp", Table: 1101}}
	c.Interfaces = []InterfaceState{{Name: "wan", VRF: "vrf-isp"}}
	c.Addresses = []Address{{Interface: "wan", CIDR: "198.51.100.1/24"}, {Interface: "lan", CIDR: "192.0.2.1/24"}, {Interface: "eth0", CIDR: "10.20.0.1/24"}}
	c.PolicyTables = []PolicyTable{{ID: 100, Name: "Other ISP", Gateway: "10.20.0.2", Interface: "eth0", Metric: 100}}
	c.PolicyRules = []PolicyRule{{Name: "Force LAN other ISP", TableID: 100, Sources: []string{"192.0.2.0/24"}, Ingress: "lan", Destinations: []string{"0.0.0.0/0"}, Priority: 10}}
	c.PreferMainSpecificRoutes = true
	c.NAT.FirewallManaged = legacy
	if anyInterface {
		c.DestinationNATRules[0].AnyIngress = true
		c.DestinationNATRules[0].Ingress = nil
	}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	mustRun(t, cmd("ip", "route", "add", "table", "1101", "default", "dev", "wan"))
	for _, n := range []string{"wan-peer", "lan-peer"} {
		mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+n+".forwarding=0"))
	}
	out := mustRun(t, Command{Args: []string{"python3", "-c", destinationNATPacketScript}})
	fmt.Print(out)
}

const destinationNATPacketScript = `import socket,struct,pathlib,subprocess,time,select
P=pathlib.Path
for iface,ip in [('wan','198.18.0.2'),('lan','192.0.2.2')]:
 mac=P('/sys/class/net',iface+'-peer','address').read_text().strip();subprocess.check_call(['ip','neigh','replace',ip,'lladdr',mac,'nud','permanent','dev',iface])
def check(raw):
 if len(raw)%2:raw+=b'\0'
 n=sum(struct.unpack('!%dH'%(len(raw)//2),raw))
 while n>>16:n=(n&65535)+(n>>16)
 return (~n)&65535
def send(iface,src,dst,sp,dp,proto,flags=2):
 a=socket.inet_aton(src);b=socket.inet_aton(dst)
 if proto==6:
  seq,ack=(1,0) if flags==2 else (100,2) if flags==18 else (2,101) if src=='198.18.0.2' else (101,2)
  body=struct.pack('!HHLLBBHHH',sp,dp,seq,ack,80,flags,65535,0,0);body=body[:16]+struct.pack('!H',check(a+b+struct.pack('!BBH',0,6,len(body))+body))+body[18:]
 else:body=struct.pack('!HHHH',sp,dp,8,0)
 ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(body),1,0,64,proto,0,a,b);ip=ip[:10]+struct.pack('!H',check(ip))+ip[12:]
 dstmac=bytes.fromhex(P('/sys/class/net',iface,'address').read_text().strip().replace(':',''));srcmac=bytes.fromhex(P('/sys/class/net',iface+'-peer','address').read_text().strip().replace(':',''))
 with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as s:s.bind((iface+'-peer',0));s.send(dstmac+srcmac+b'\x08\x00'+ip+body)
def receive(s,src,dst,sp,dp,proto):
 end=time.monotonic()+2
 while time.monotonic()<end:
  if not select.select([s],[],[],.1)[0]:continue
  raw=s.recv(65536)
  if len(raw)<42 or raw[12:14]!=b'\x08\x00':continue
  ip=raw[14:];n=(ip[0]&15)*4
  if ip[9]==proto and socket.inet_ntoa(ip[12:16])==src and socket.inet_ntoa(ip[16:20])==dst and struct.unpack('!HH',ip[n:n+4])==(sp,dp):return
 raise AssertionError(('Missing translated packet',src,dst,sp,dp,proto))
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as wan,socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as lan:
 wan.bind(('wan-peer',0));lan.bind(('lan-peer',0))
 for proto,sp in [(6,41000),(17,41001)]:
  send('wan','198.18.0.2','203.0.113.10',sp,8443,proto);receive(lan,'198.18.0.2','192.0.2.2',sp,443,proto)
  send('lan','192.0.2.2','198.18.0.2',443,sp,proto,18);receive(wan,'203.0.113.10','198.18.0.2',8443,sp,proto)
 send('wan','198.18.0.2','203.0.113.10',41000,8443,6,16);receive(lan,'198.18.0.2','192.0.2.2',41000,443,6)
 send('lan','192.0.2.2','198.18.0.2',443,41000,6,16);receive(wan,'203.0.113.10','198.18.0.2',8443,41000,6)
print('PASS: TCP/UDP DNAT address and port translation, established packets, reverse NAT, VRF reply symmetry despite LAN PBR and main-route preference')
`

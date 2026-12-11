package main

import (
 "fmt"
 "strings"
 "testing"
)

func TestKernelFirewallSubnetPackets(t *testing.T) {
 e:=kernelEngine(t)
 for _,name:=range []string{"lan","wan"} {
  mustRun(t,cmd("ip","link","add",name,"type","veth","peer","name",name+"-peer"))
  for _,dev:=range []string{name,name+"-peer"} {mustRun(t,cmd("ip","link","set",dev,"up"))}
 }
 c:=Config{Addresses:[]Address{{Interface:"lan",CIDR:"192.0.2.1/24"},{Interface:"lan",CIDR:"192.0.3.1/24"},{Interface:"wan",CIDR:"198.18.0.1/24"},{Interface:"wan",CIDR:"198.18.1.1/24"}},FirewallRules:[]FirewallRule{
  {Name:"Scoped filter",Protocol:"udp",DestinationPort:443,Sources:[]string{"192.0.2.0/24"},Destinations:[]string{"198.18.0.0/24"},SourceExcludedSubnets:[]string{"192.0.2.3/32","192.0.2.4/32"},DestinationExcludedSubnets:[]string{"198.18.0.3/32"}},
  {Name:"Later filter",Protocol:"udp",DestinationPort:443,Sources:[]string{"192.0.2.4/32"}},
  {Name:"Any protocol",Protocol:"any",Sources:[]string{"192.0.3.3/32"},Destinations:[]string{"198.18.1.2/32"}},
 }}
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 mustRun(t,cmd("sysctl","-w","net.ipv4.ip_forward=1"))
 for _,name:=range []string{"lan-peer","wan-peer"} {mustRun(t,cmd("sysctl","-w","net.ipv4.conf."+name+".forwarding=0"))}
 prefix:=strings.Split(destinationNATPacketScript,"with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as wan")[0]
 prefix=strings.Replace(prefix,"P=pathlib.Path","import json\nP=pathlib.Path\ndef macaddr(iface):return json.loads(subprocess.check_output(['ip','-j','link','show',iface],text=True))[0]['address']",1)
 prefix=strings.ReplaceAll(prefix,"P('/sys/class/net',iface+'-peer','address').read_text().strip()","macaddr(iface+'-peer')")
 prefix=strings.ReplaceAll(prefix,"P('/sys/class/net',iface,'address').read_text().strip()","macaddr(iface)")
 fmt.Print(mustRun(t,Command{Args:[]string{"python3","-c",prefix+firewallSubnetPacketCases}}))
}

const firewallSubnetPacketCases=`
for ip in ['198.18.0.3','198.18.1.2']:
 mac=macaddr('wan-peer');subprocess.check_call(['ip','neigh','replace',ip,'lladdr',mac,'nud','permanent','dev','wan'])
cases=[
 ('192.0.2.2','198.18.0.2',17,443,True),
 ('192.0.2.3','198.18.0.2',17,443,False),
 ('192.0.2.2','198.18.0.3',17,443,False),
 ('192.0.2.3','198.18.0.3',17,443,False),
 ('192.0.2.4','198.18.0.2',17,443,True),
 ('192.0.3.2','198.18.0.2',17,443,False),
 ('192.0.2.2','198.18.1.2',17,443,False),
 ('192.0.2.2','198.18.0.2',6,443,False),
 ('192.0.2.2','198.18.0.2',17,53,False),
 ('192.0.3.3','198.18.1.2',17,53,True),
 ('192.0.3.3','198.18.1.2',6,443,True),
]
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))as capture:
 capture.bind(('wan-peer',0))
 for i,(src,dst,proto,dp,drop)in enumerate(cases):
  sp=46000+i;send('lan',src,dst,sp,dp,proto)
  if not drop:receive(capture,src,dst,sp,dp,proto);continue
  end=time.monotonic()+.25
  while time.monotonic()<end:
   if not select.select([capture],[],[],.05)[0]:continue
   frame=capture.recv(65536)
   if len(frame)<42 or frame[12:14]!=b'\x08\x00':continue
   ip=frame[14:];off=(ip[0]&15)*4
   if ip[9]==proto and socket.inet_ntoa(ip[12:16])==src and socket.inet_ntoa(ip[16:20])==dst and struct.unpack('!HH',ip[off:off+4])==(sp,dp):raise AssertionError(('Blocked packet passed',i,src,dst,proto,dp))
print('PASS: 11 actual TCP/UDP packet cases; source/destination includes; both exclusions; exclusions do not bypass later rules; Any protocol; unmatched source/destination/protocol/port pass')
`

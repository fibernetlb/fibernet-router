package main

import("encoding/json";"strings";"testing")

func TestSourceNATTransportValidationAndDerivation(t *testing.T){
 c:=combinedNATFixture();m:=TransportMatch{Protocol:"udp",SourcePorts:"5000, 5001-5010; 5000",DestinationPorts:"443,8443"};c.SourceNATRules[0].TransportMatch=m
 if err:=validate(c);err!=nil {t.Fatal(err)}
 derived:=allPolicyRules(c);if len(derived)!=1||!sameTransportMatch(derived[0].TransportMatch,m) {t.Fatal("routing lost NAT protocol/port predicates")}
 for _,nft:=range []string{sourceNATNFT(c),policyNFT(c)} {if !strings.Contains(nft,"meta l4proto udp udp sport { 5000-5010 } udp dport { 443, 8443 }") {t.Fatal(nft)}}
 for _,bad:=range []TransportMatch{{SourcePorts:"443"},{Protocol:"icmp",DestinationPorts:"443"},{Protocol:"tcp",SourcePorts:"0"},{Protocol:"udp",DestinationPorts:"65536"},{Protocol:"tcp",SourcePorts:"90-80"},{Protocol:"tcp",DestinationPorts:"443; drop"},{Protocol:"exec"}} {if validateTransportMatch(bad)==nil {t.Fatal("unsafe/invalid protocol match accepted",bad)}}
 other:=c.SourceNATRules[0];other.Name="TCP service";other.TransportMatch.Protocol="tcp";other.RoutingPriority=0;other.RoutingVRF="";c.SourceNATRules[0].RoutingPriority=0;c.SourceNATRules[0].RoutingVRF="";c.SourceNATRules=append(c.SourceNATRules,other)
 if err:=validateSourceNAT(c);err!=nil {t.Fatal("distinct protocol rules rejected",err)}
 if !sameTransportMatch(TransportMatch{Protocol:"tcp",SourcePorts:"80,81"},TransportMatch{Protocol:"TCP",SourcePorts:"80-81"}) {t.Fatal("canonical port match differs")}
}
func TestKernelSourceNATTransportMatching(t *testing.T){
 kernelEngine(t);mustRun(t,cmd("ip","addr","add","100.100.60.1/24","dev","eth0"));mustRun(t,cmd("ip","route","add","203.0.113.0/24","dev","eth0"))
 c:=Config{SourceNATRules:[]SourceNATRule{{Name:"UDP selected",TransportMatch:TransportMatch{Protocol:"udp",SourcePorts:"40000-40010",DestinationPorts:"443"},Sources:[]string{"100.100.60.0/24"},Ingress:"lan0",Egress:[]string{"eth0"},PublicIP:"95.214.212.100"},{Name:"Fallback",Sources:[]string{"100.100.60.0/24"},Ingress:"lan0",Egress:[]string{"eth0"},PublicIP:"95.214.212.101"}},PolicyTables:[]PolicyTable{{ID:100,Name:"Test",Gateway:"100.100.60.2",Interface:"eth0",Metric:100}},PolicyRules:[]PolicyRule{{Name:"Selected",TransportMatch:TransportMatch{Protocol:"udp",SourcePorts:"40000-40010",DestinationPorts:"443"},TableID:100,Ingress:"lan0",Sources:[]string{"100.100.60.0/24"},Destinations:[]string{"203.0.113.0/24"},Priority:1},{Name:"Fallback",TableID:100,Ingress:"lan0",Sources:[]string{"100.100.60.0/24"},Destinations:[]string{"203.0.113.0/24"},Priority:2}}}
 policy:=strings.Replace(policyNFT(c),"hook prerouting","hook output",1);policy=strings.ReplaceAll(policy,`iifname "lan0"`,`oifname "eth0"`);nat:=strings.ReplaceAll(sourceNATNFT(c),`iifname "lan0"`,`oifname "eth0"`)
 mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:policy+nat})
 script:=`import socket
for source,destination in [(40001,443),(40001,80),(41000,443)]:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('100.100.60.1',source));s.sendto(b'test',('203.0.113.1',destination));s.close()
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(.15);s.bind(('100.100.60.1',40002));s.connect_ex(('203.0.113.1',443));s.close()
`
 mustRun(t,Command{Args:[]string{"python3","-c",script}})
 for _,target:=range [][]string{{"ip",sourceNATTable,"postrouting"},{"inet",policyTableName,"select_table"}} {raw:=mustRun(t,cmd("nft","-j","list","chain",target[0],target[1],target[2]));var doc sourceNATCounterDocument;if err:=json.Unmarshal([]byte(raw),&doc);err!=nil {t.Fatal(err)};counts:=[]uint64{};for _,entry:=range doc.NFT {if entry.Rule!=nil {for _,expr:=range entry.Rule.Expr {if expr.Counter!=nil {counts=append(counts,expr.Counter.Packets)}}}};if !same(counts,[]uint64{1,3}) {t.Fatal("only UDP with both matching ports must select first rule",target,counts)}}
}
func TestTorchScopeTransportMatch(t *testing.T){
 c:=Config{SourceNATRules:[]SourceNATRule{{Name:"HTTPS",Ingress:"probe0",Sources:[]string{"192.0.2.0/24"},TransportMatch:TransportMatch{Protocol:"udp",SourcePorts:"1000-2000",DestinationPorts:"443"}}}}
 r:=scopeRequest(t,c,"source-nat","HTTPS","probe0");p:=torchPacket{macProtocol:"ip",key:flowKey{source:"192.0.2.1",destination:"198.51.100.1",protocol:17,sourcePort:1500,destinationPort:443}}
 if !r.scopeFilter.matches(p) {t.Fatal("matching UDP missing")};p.key.destinationPort=80;if r.scopeFilter.matches(p) {t.Fatal("wrong destination port included")};p.key.destinationPort=443;p.key.protocol=6;if r.scopeFilter.matches(p) {t.Fatal("TCP incorrectly included")}
}

func TestKernelSourceNATMultipleProtocols(t *testing.T){
 kernelEngine(t);mustRun(t,cmd("ip","addr","add","100.100.60.1/24","dev","eth0"));mustRun(t,cmd("ip","route","add","203.0.113.0/24","dev","eth0"))
 c:=Config{SourceNATRules:[]SourceNATRule{{Name:"UDP selected",TransportMatch:TransportMatch{Protocol:"tcp,udp",SourcePorts:"40000-40010",DestinationPorts:"443"},Sources:[]string{"100.100.60.0/24"},Ingress:"lan0",Egress:[]string{"eth0"},PublicIP:"95.214.212.100"},{Name:"Fallback",Sources:[]string{"100.100.60.0/24"},Ingress:"lan0",Egress:[]string{"eth0"},PublicIP:"95.214.212.101"}},PolicyTables:[]PolicyTable{{ID:100,Name:"Test",Gateway:"100.100.60.2",Interface:"eth0",Metric:100}},PolicyRules:[]PolicyRule{{Name:"Selected",TransportMatch:TransportMatch{Protocol:"tcp,udp",SourcePorts:"40000-40010",DestinationPorts:"443"},TableID:100,Ingress:"lan0",Sources:[]string{"100.100.60.0/24"},Destinations:[]string{"203.0.113.0/24"},Priority:1},{Name:"Fallback",TableID:100,Ingress:"lan0",Sources:[]string{"100.100.60.0/24"},Destinations:[]string{"203.0.113.0/24"},Priority:2}}}
 policy:=strings.Replace(policyNFT(c),"hook prerouting","hook output",1);policy=strings.ReplaceAll(policy,`iifname "lan0"`,`oifname "eth0"`);nat:=strings.ReplaceAll(sourceNATNFT(c),`iifname "lan0"`,`oifname "eth0"`)
 mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:policy+nat})
 script:=`import socket
for source,destination in [(40001,443),(40001,80),(41000,443)]:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('100.100.60.1',source));s.sendto(b'test',('203.0.113.1',destination));s.close()
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(.15);s.bind(('100.100.60.1',40002));s.connect_ex(('203.0.113.1',443));s.close()
`
 mustRun(t,Command{Args:[]string{"python3","-c",script}})
 for _,target:=range [][]string{{"ip",sourceNATTable,"postrouting"},{"inet",policyTableName,"select_table"}} {raw:=mustRun(t,cmd("nft","-j","list","chain",target[0],target[1],target[2]));var doc sourceNATCounterDocument;if err:=json.Unmarshal([]byte(raw),&doc);err!=nil {t.Fatal(err)};counts:=[]uint64{};for _,entry:=range doc.NFT {if entry.Rule!=nil {for _,expr:=range entry.Rule.Expr {if expr.Counter!=nil {counts=append(counts,expr.Counter.Packets)}}}};if !same(counts,[]uint64{2,2}) {t.Fatal("only UDP with both matching ports must select first rule",target,counts)}}
}
func TestMultipleProtocolSemantics(t *testing.T){
 a:=TransportMatch{Protocol:"UDP, tcp; TCP",DestinationPorts:"443"};b:=TransportMatch{Protocol:"tcp,udp",DestinationPorts:"443"}
 if !sameTransportMatch(a,b){t.Fatal("protocol sets must canonicalize")};if err:=validateTransportMatch(a);err!=nil{t.Fatal(err)}
 if got:=transportNFT(a,false);got!=" meta l4proto { tcp, udp } th dport { 443 }"{t.Fatal(got)}
 if got:=transportNFT(TransportMatch{Protocol:"icmp,tcp,udp"},false);!strings.Contains(got,"{ icmp, tcp, udp }"){t.Fatal(got)}
 for _,bad:=range []string{"tcp,any","tcp,exec",",;"}{if _,err:=transportProtocol(bad);err==nil{t.Fatal("invalid protocol accepted",bad)}}
 if validateTransportMatch(TransportMatch{Protocol:"tcp,icmp",DestinationPorts:"443"})==nil{t.Fatal("mixed non-port protocol accepted with ports")}
 c:=Config{SourceNATRules:[]SourceNATRule{{Name:"multi",Ingress:"probe0",TransportMatch:a}}};q:=scopeRequest(t,c,"source-nat","multi","probe0")
 for _,proto:=range []uint8{6,17,1,132}{p:=torchPacket{macProtocol:"ip",key:flowKey{protocol:proto,destinationPort:443}};if q.scopeFilter.matches(p)!=(proto==6||proto==17){t.Fatal("Torch protocol set mismatch",proto)}}
}

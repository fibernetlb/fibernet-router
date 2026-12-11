package main

import (
 "encoding/json"
 "net"
 "os"
 "os/exec"
 "strings"
 "testing"
)

func TestQoSExcludedPortsValidationAndReplyOrientation(t *testing.T){
 r:=QoSPriorityRule{Name:"Web except DNS",TransportMatch:TransportMatch{Protocol:"tcp,udp",SourcePorts:"40000-50000",DestinationPorts:"443,8443"},SourceExcludedPorts:"45000-45010",DestinationExcludedPorts:"443"}
 if e:=validateQoSPriorityRules([]QoSPriorityRule{r});e!=nil{t.Fatal(e)}
 text:=qosTrafficReplyMatch(r)
 for _,want:=range []string{"meta l4proto { tcp, udp }","th sport { 443, 8443 }","th dport { 40000-50000 }","th dport != { 45000-45010 }","th sport != { 443 }"}{if !strings.Contains(text,want){t.Fatal(want,text)}}
 encoded,_:=json.Marshal(r);var decoded QoSPriorityRule;if e:=json.Unmarshal(encoded,&decoded);e!=nil||decoded.SourceExcludedPorts!=r.SourceExcludedPorts||decoded.DestinationExcludedPorts!=r.DestinationExcludedPorts{t.Fatal("Port exclusions lost on save/load",e)}
 p:=defaultSmartQoS();p.Enabled=true;p.RuleOrderByPosition=true;p.Rules=[]QoSPriorityRule{r,{Name:"Fallback",TransportMatch:TransportMatch{Protocol:"tcp,udp"},Priority:4}}
 text=smartClassifyRules(p);if strings.Index(text,`return comment "Web except DNS"`)>strings.Index(text,`return comment "Fallback"`){t.Fatal("Exclusion changed first-match order",text)}
 if !strings.Contains(qosPriorityNFT(QoSProfile{PriorityRules:[]QoSPriorityRule{r}}),"th sport != { 443 }"){t.Fatal("Legacy classifier omitted exclusions")}
 p.Rules[0].Disabled=true;if strings.Contains(smartClassifyRules(p),"45000-45010"){t.Fatal("Disabled rule still matches")}
}
func TestQoSExcludedPortsRejectInvalidOrNonTransport(t *testing.T){
 for _,r:=range []QoSPriorityRule{
  {Name:"Bad",TransportMatch:TransportMatch{Protocol:"icmp"},SourceExcludedPorts:"443"},
  {Name:"Bad",DestinationExcludedPorts:"443"},
  {Name:"Bad",TransportMatch:TransportMatch{Protocol:"tcp,icmp"},DestinationExcludedPorts:"443"},
  {Name:"Bad",TransportMatch:TransportMatch{Protocol:"udp"},DestinationExcludedPorts:"65536"},
  {Name:"Bad",TransportMatch:TransportMatch{Protocol:"tcp"},SourceExcludedPorts:"443; flush ruleset"},
  {Name:"Bad",TransportMatch:TransportMatch{Protocol:"udp"},SourceExcludedPorts:"9000-80"},
 }{if validateQoSPriorityRules([]QoSPriorityRule{r})==nil{t.Fatal("Accepted invalid excluded ports",r)}}
}
func TestQoSExcludedPortsKernel(t *testing.T){
 if os.Getenv("QOS_EXCLUSIONS_KERNEL")!="1"{t.Skip("Run only inside an isolated network namespace")}
 command:=func(name string,args ...string)[]byte{out,e:=exec.Command(name,args...).CombinedOutput();if e!=nil{t.Fatal(name,e,string(out))};return out}
 command("ip","link","set","lo","up")
 r:=QoSPriorityRule{Name:"Preferred",TransportMatch:TransportMatch{Protocol:"udp",SourcePorts:"40000-50000"},SourceExcludedPorts:"45000-45010",DestinationExcludedPorts:"443"}
 text:="table inet qos_exclusions_probe {\n counter priority_hit {}\n counter fallback_hit {}\n chain out {\n type filter hook output priority 0; policy accept;\n meta l4proto != udp return;\n "+qosTrafficReplyMatch(r)+" counter name priority_hit return;\n counter name fallback_hit;\n }\n}\n"
 cmd:=exec.Command("nft","-f","-");cmd.Stdin=strings.NewReader(text);if out,e:=cmd.CombinedOutput();e!=nil{t.Fatal(e,string(out),text)}
 for _,pair:=range [][2]int{{8443,46000},{8443,45005},{443,46000}}{
  conn,e:=net.DialUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:pair[0]},&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:pair[1]});if e!=nil{t.Fatal(e)};_,e=conn.Write([]byte("qos-probe"));conn.Close();if e!=nil{t.Fatal(e)}
 }
 var result struct{NFTables []struct{Counter *struct{Name string;Packets uint64}}};if e:=json.Unmarshal(command("nft","-j","list","table","inet","qos_exclusions_probe"),&result);e!=nil{t.Fatal(e)}
 counts:=map[string]uint64{};for _,item:=range result.NFTables{if item.Counter!=nil{counts[item.Counter.Name]=item.Counter.Packets}}
 if counts["priority_hit"]!=1||counts["fallback_hit"]!=2{t.Fatal("Excluded traffic did not reach next rule",counts)}
}

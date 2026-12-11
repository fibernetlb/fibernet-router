package main

import("testing";"strings";"context";"encoding/json";"time")

func sourceNextHopFixture()Config{c:=sourceNATFixture();r:=&c.SourceNATRules[0];r.Egress=[]string{"eth0"};r.NextHop="10.22.60.1";r.Destinations=[]string{"91.240.83.0/26"};r.RoutingPriority=5;c.Addresses=[]Address{{Interface:"eth0",CIDR:"10.22.60.2/29"},{Interface:"lan0",CIDR:"10.10.0.1/30"}};c.Routes=[]Route{{Destination:"100.108.184.3/32",Gateway:"10.10.0.2",Interface:"lan0",Metric:100}};return c}
func TestSourceNATNextHopValidationAndDerivedObjects(t *testing.T){
 c:=sourceNextHopFixture();if err:=validate(c);err!=nil{t.Fatal(err)};if len(c.PolicyTables)!=0||len(c.PolicyRules)!=0{t.Fatal("extra saved settings")};tables:=allPolicyTables(c);rules:=allPolicyRules(c);if len(tables)!=1||len(rules)!=1||tables[0].ID!=30000||!rules[0].NextHop||policyRuleMark(c,rules[0])!="0x4e467530"{t.Fatal(tables,rules)}
 if nft:=policyNFT(c);!strings.Contains(nft,"91.240.83.0/26")||!strings.Contains(nft,"0x4e467530"){t.Fatal(nft)};if !strings.Contains(sourceNATNFT(c),"snat to 95.214.212.100"){t.Fatal("lost NAT")}
 for _,change:=range []func(*SourceNATRule){func(r *SourceNATRule){r.NextHop="0.0.0.0"},func(r *SourceNATRule){r.NextHop="10.22.60.1;reboot"},func(r *SourceNATRule){r.Egress=append(r.Egress,"wan1")},func(r *SourceNATRule){r.Destinations=nil},func(r *SourceNATRule){r.RoutingPriority=0}}{bad:=sourceNextHopFixture();change(&bad.SourceNATRules[0]);if validate(bad)==nil{t.Fatal("invalid next hop accepted")}}
 c.SourceNATRules[0].Disabled=true;if len(activePolicy(c))!=0||strings.Contains(sourceNATNFT(c),"snat to"){t.Fatal("disabled rule remains active")}
 c=sourceNextHopFixture();c.Interfaces=[]InterfaceState{{Name:"eth0",Disabled:true}};if len(activePolicy(c))!=0{t.Fatal("disabled egress still selects table")}
 vrf:=combinedNATFixture();vrf.SourceNATRules[0].NextHop="10.190.227.129";if err:=validate(vrf);err!=nil{t.Fatal("VRF next hop rejected",err)};returns,_:=clientObjects(vrf);if len(returns)==0{t.Fatal("VRF return route lost")};if len(vrfPolicyTargets(vrf))!=0{t.Fatal("inline next hop acquired a redundant VRF mark selector")}
}
func TestSourceNATNextHopOwnershipAndSafeAutoPlan(t *testing.T){
 c:=sourceNextHopFixture();table:=allPolicyTables(c)[0];r:=map[string]any{"priority":830,"table":30000,"fwmark":"0x4e467530","protocol":242};if !matchesPolicyTableRule(r,table){t.Fatal("owned rule rejected")};r["protocol"]=1;if matchesPolicyTableRule(r,table){t.Fatal("foreign rule accepted")}
 route:=tableRoutes(table)[1];step:=Step{Description:"Set route",Do:route.command("add"),Undo:route.command("del")};if !sourceNATNextHopStepAllowed(step,Config{},c){t.Fatal("derived route not allowed")};step.Do=cmd("ip","route","flush","table","main");if sourceNATNextHopStepAllowed(step,Config{},c){t.Fatal("unrelated route allowed")}
}
func TestKernelSourceNATNextHopLifecycle(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"));c:=sourceNextHopFixture();c.PreferMainSpecificRoutes=true
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e);mustRun(t,cmd("ip","route","add","91.240.83.0/26","dev","lan0","proto","bgp"));main:=mustRun(t,cmd("ip","-4","route","show","table","main"))
 lookup:=mustRun(t,cmd("ip","-4","route","get","91.240.83.1","from","100.108.184.3","iif","lan0","mark","0x4e467530"));if !strings.Contains(lookup,"via 10.22.60.1 dev eth0"){t.Fatal("specific-route preference bypassed explicit next hop",lookup)}
 if err:=e.restoreManaged();err!=nil{t.Fatal("restore",err)}
 second:=e.Current.SourceNATRules[0];second.Name="Second next hop";second.NextHop="10.22.60.3";second.PublicIP="95.214.212.101";second.RoutingPriority=6;c=e.Current;c.SourceNATRules=append(c.SourceNATRules,second);if _,err:=e.apply(c);err!=nil{t.Fatal("two selectors at priority 830",err)};keepForTest(t,e)
 s:=&Server{Engine:e,AuxiliaryConfigReview:func(context.Context,Config,bool)error{return nil}};if err:=s.applySourceNATOrder(context.Background(),sourceNATOrderRevision(e.Current),[]string{second.Name,e.Current.SourceNATRules[0].Name});err!=nil{t.Fatal("inline-table reorder",err)}
 c=e.Current;c.SourceNATRules=append([]SourceNATRule(nil),c.SourceNATRules...);for i:=range c.SourceNATRules{c.SourceNATRules[i].Disabled=true};if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e);rules:=mustRun(t,cmd("ip","-4","rule","show"));if strings.Contains(rules,"0x4e46"){t.Fatal("disable left next-hop selectors",rules)}
 if err:=e.restoreManaged();err!=nil{t.Fatal("disabled restore",err)};c=e.Current;c.SourceNATRules=nil;if _,err:=e.apply(c);err!=nil{t.Fatal("remove",err)};keepForTest(t,e)
 if main!=mustRun(t,cmd("ip","-4","route","show","table","main")){t.Fatal("inline next hop changed main routes")}
}
func TestKernelSourceNATNextHopRejectForeignRoute(t *testing.T){e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"));mustRun(t,cmd("ip","route","add","table","30000","192.0.2.0/24","dev","eth0","proto","static"));if _,err:=e.plan(sourceNextHopFixture());err==nil{t.Fatal("foreign table adopted")};out:=mustRun(t,cmd("ip","-j","route","show","table","30000"));var rows []any;if json.Unmarshal([]byte(out),&rows)!=nil||len(rows)!=1{t.Fatal("foreign route changed",out)}}

func TestKernelSourceNATNextHopPackets(t *testing.T){
 e:=kernelEngine(t)
 for _,p:=range [][2]string{{"client","192.0.2.1/24"},{"server","198.51.100.1/24"}}{n:=p[0];mustRun(t,cmd("ip","link","add",n,"type","veth","peer","name",n+"-peer"));for _,v:=range []string{n,n+"-peer"}{mustRun(t,cmd("ip","link","set",v,"up"));mustRun(t,cmd("sysctl","-w","net.ipv4.conf."+v+".rp_filter=0"))}}
 c:=Config{Addresses:[]Address{{Interface:"client",CIDR:"192.0.2.1/24"},{Interface:"server",CIDR:"198.51.100.1/24"}},PreferMainSpecificRoutes:true,SourceNATRules:[]SourceNATRule{{Name:"Inline gateway",Sources:[]string{"192.0.2.0/24"},Destinations:[]string{"198.51.100.0/24"},Ingress:"client",Egress:[]string{"server"},NextHop:"198.51.100.2",RoutingPriority:1,PublicIP:"203.0.113.1"}}}
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e);mustRun(t,cmd("ip","route","add","198.51.100.2/31","dev","eth0","proto","bgp"));mustRun(t,cmd("sysctl","-w","net.ipv4.conf.all.rp_filter=0"))
 mustRun(t,Command{Args:[]string{"python3","-c",natCleanupPacketScript,"old"}})
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel();sock,err:=openNATConntrack(ctx);if err!=nil{t.Fatal(err)};defer sock.close();flows,err:=sock.dump();if err!=nil||len(flows)!=5{t.Fatal("next-hop packet mappings",len(flows),err)};public:=natFlow("192.0.2.2","198.51.100.2","203.0.113.1").Public;for _,f:=range flows{if f.Public!=public{t.Fatal("TCP/UDP/ICMP bypassed next-hop SNAT",f)}}
}

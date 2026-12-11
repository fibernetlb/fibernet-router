package main
import("testing";"strings";"context";"net/netip")
func TestSpecificRoutePreferencePreservesNATDecisionSafety(t *testing.T){
 old:=natCleanupFixture();old.SourceNATRules[0].RoutingVRF="vrf-nova";old.SourceNATRules[0].PublicIP="91.240.83.186"
 cdn:=old.SourceNATRules[0];cdn.Name="CDN NAT";cdn.RoutingVRF="";cdn.PublicIP="95.214.212.100";cdn.Egress=[]string{"cdn0"};old.SourceNATRules=append(old.SourceNATRules,cdn)
 routes:=[]natSpecificRoute{{Prefix:netip.MustParsePrefix("77.75.91.128/26"),Outputs:[]string{"cdn0"}}};rules:=compileNATCleanup(old)
 flow:=natFlow("100.100.100.7","77.75.91.145","91.240.83.186")
 reset,amb:=natCleanupNeededWithRoutes(rules,rules,flow,routes,false,true);if !reset||amb{t.Fatal("stale provider mapping",reset,amb)}
 flow.Public=natIPv4(netip.MustParseAddr("95.214.212.100"));reset,amb=natCleanupNeededWithRoutes(rules,rules,flow,routes,false,true);if reset||amb{t.Fatal("already correct mapping",reset,amb)}
 flow=natFlow("100.100.100.7","8.8.8.8","91.240.83.186");reset,amb=natCleanupNeededWithRoutes(rules,rules,flow,routes,false,true);if reset||amb{t.Fatal("default-provider session changed",reset,amb)}
 routes[0].Outputs=[]string{"cdn0","cdn1"};flow.Destination=natIPv4(netip.MustParseAddr("77.75.91.145"));reset,amb=natCleanupNeededWithRoutes(rules,rules,flow,routes,false,true);if reset||!amb{t.Fatal("ambiguous ECMP deleted",reset,amb)}
}
func TestKernelSpecificRoutesWinBeforeManagedPolicyMarks(t *testing.T){
 e:=kernelEngine(t)
 for _,name:=range []string{"isp0","cdn0","wire0"}{mustRun(t,cmd("ip","link","add",name,"type","dummy"));mustRun(t,cmd("ip","link","set",name,"up"))}
 mustRun(t,cmd("ip","addr","add","192.0.2.1/24","dev","eth0"))
 mustRun(t,cmd("sysctl","-w","net.ipv4.ip_forward=1"));mustRun(t,cmd("sysctl","-w","net.ipv4.conf.all.rp_filter=0"));mustRun(t,cmd("sysctl","-w","net.ipv4.conf.eth0.rp_filter=0"))
 mustRun(t,cmd("ip","route","add","default","dev","eth0"))
 mustRun(t,cmd("ip","route","add","77.75.91.128/26","dev","cdn0","proto","bgp"))
 for _,table:=range []string{"100","1103"}{mustRun(t,cmd("ip","route","add","table",table,"default","dev","isp0"))}
 mustRun(t,cmd("ip","route","add","table","20104","default","dev","wire0"))
 mustRun(t,cmd("ip","rule","add","priority","850","fwmark","0x4e45044f","table","1103"))
 mustRun(t,cmd("ip","rule","add","priority","10100","fwmark","0x4e440064","table","100"))
 mustRun(t,cmd("ip","rule","add","priority","900","fwmark","0x50425201","table","20104"))
 mustRun(t,cmd("ip","rule","add","priority","860","fwmark","0x1234","table","100"))
 route:=func(ip,mark,want string){t.Helper();out:=mustRun(t,cmd("ip","-4","route","get",ip,"from","100.100.60.75","iif","eth0","mark",mark));if !strings.Contains(out,"dev "+want){t.Fatal(ip,mark,out)}}
 route("77.75.91.145","0x4e45044f","isp0")
 c:=Config{PreferMainSpecificRoutes:true};if _,err:=e.apply(c);err!=nil{t.Fatal(err)}
 route("77.75.91.145","0x4e45044f","cdn0");route("77.75.91.145","0x4e440064","cdn0")
 route("8.8.8.8","0x4e45044f","isp0");route("8.8.8.8","0x4e440064","isp0")
 route("77.75.91.145","0x50425201","wire0");route("77.75.91.145","0x1234","isp0")
 if err:=e.rollbackLocked();err!=nil{t.Fatal(err)};route("77.75.91.145","0x4e45044f","isp0")
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 if err:=e.restoreManaged();err!=nil{t.Fatal("restore existing rule",err,mustRun(t,cmd("ip","-j","-4","rule","show")))}
 mustRun(t,specificRouteCommand("del"));if err:=e.restoreManaged();err!=nil{t.Fatal("repair missing rule",err)}
 route("77.75.91.145","0x4e45044f","cdn0")
 routes,err:=natSpecificRoutes(context.Background());if err!=nil{t.Fatal(err)};out,found,amb:=natSpecificOutput(routes,natFlow("100.100.60.75","77.75.91.145","91.240.83.186"));if !found||amb||out!="cdn0"{t.Fatal(out,found,amb)}
 if _,err:=e.apply(Config{});err!=nil{t.Fatal(err)};keepForTest(t,e);route("77.75.91.145","0x4e45044f","isp0")
 mustRun(t,cmd("ip","rule","add","priority","840","table","main"))
 if _,err:=e.apply(c);err==nil{t.Fatal("foreign priority was adopted")}
 if out:=mustRun(t,cmd("ip","-4","rule","show"));!strings.Contains(out,"840:"){t.Fatal("foreign rule removed")}
}

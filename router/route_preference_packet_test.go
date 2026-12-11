package main
import("testing";"context";"time";"strings";"fmt";"net/netip")
func TestKernelSpecificRoutePreferenceNATAndWithdrawal(t *testing.T){
 kernelEngine(t)
 for _,p:=range [][2]string{{"client","192.0.2.1/24"},{"server","198.51.100.1/24"}}{n:=p[0];mustRun(t,cmd("ip","link","add",n,"type","veth","peer","name",n+"-peer"));for _,v:=range []string{n,n+"-peer"}{mustRun(t,cmd("ip","link","set",v,"up"));mustRun(t,cmd("sysctl","-w","net.ipv4.conf."+v+".rp_filter=0"))};mustRun(t,cmd("ip","addr","add",p[1],"dev",n))}
 mustRun(t,cmd("ip","link","add","isp0","type","dummy"));mustRun(t,cmd("ip","link","set","isp0","up"))
 mustRun(t,cmd("sysctl","-w","net.ipv4.ip_forward=1"));mustRun(t,cmd("sysctl","-w","net.ipv4.conf.all.rp_filter=0"))
 mustRun(t,cmd("ip","route","add","77.75.91.128/26","dev","server","proto","bgp"))
 mustRun(t,cmd("ip","route","add","table","1103","default","dev","isp0"));mustRun(t,cmd("ip","rule","add","priority","850","fwmark","0x4e45044f","table","1103"))
 for _,dst:=range []string{"77.75.91.145","77.75.91.146"}{mustRun(t,cmd("ip","neigh","replace",dst,"lladdr","02:00:00:00:00:04","nud","permanent","dev","isp0"))}
 old:=Config{SourceNATRules:[]SourceNATRule{{Name:"Provider NAT",Sources:[]string{"192.0.2.0/24"},Destinations:[]string{"0.0.0.0/0"},RoutingVRF:"provider",PublicIP:"203.0.113.1",Ingress:"client",Egress:[]string{"isp0"}},{Name:"CDN NAT",Sources:[]string{"192.0.2.0/24"},PublicIP:"203.0.113.2",Ingress:"client",Egress:[]string{"server"}}}}
 mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:sourceNATNFT(old)+"table inet test_provider_mark {\n chain classify {\n  type filter hook prerouting priority mangle; policy accept;\n  iifname \"client\" meta mark set 0x4e45044f\n }\n}\n"})
 script:=strings.ReplaceAll(strings.ReplaceAll(natCleanupPacketScript,"198.51.100.2","77.75.91.145"),"198.51.100.3","77.75.91.146")
 send:=func(script,phase string){t.Helper();mustRun(t,Command{Args:[]string{"python3","-c",script,phase}})}
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel();sock,err:=openNATConntrack(ctx);if err!=nil{t.Fatal(err)};defer sock.close()
 check:=func(count int,public string){t.Helper();flows,err:=sock.dump();if err!=nil||len(flows)!=count{t.Fatal("mapping count",len(flows),count,err)};want:=natIPv4(netip.MustParseAddr(public));for _,f:=range flows{if f.Public!=want{t.Fatal("wrong NAT public IP",f.Public,public)}}}
 send(script,"old");check(5,"203.0.113.1")
 mustRun(t,specificRouteCommand("add"));next:=old;next.PreferMainSpecificRoutes=true
 send(script,"new")
 report,err:=cleanupSourceNAT(ctx,old,next);if err!=nil||report.Reset!=5||report.Ambiguous!=0{t.Fatal(report,err)}
 check(1,"203.0.113.2");send(script,"old");check(6,"203.0.113.2")
 mustRun(t,cmd("ip","route","del","77.75.91.128/26","dev","server","proto","bgp"))
 send(strings.ReplaceAll(script,"41002","41006"),"new")
 flows,err:=sock.dump();if err!=nil||len(flows)!=7{t.Fatal(len(flows),err)};found:=false;for _,f:=range flows{if f.SourcePort==41006{found=true;if f.Public!=natIPv4(netip.MustParseAddr("203.0.113.1")){t.Fatal("withdrawal did not restore provider NAT")}}};if !found{t.Fatal("missing fresh withdrawal test flow")}
 fmt.Println("PASS: marked TCP/UDP/ICMP use BGP and CDN NAT, stale provider NAT reset, fresh CDN binding kept, withdrawal restores provider for new traffic")
}

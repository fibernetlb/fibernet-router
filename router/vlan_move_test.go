package main

import("encoding/json";"errors";"fmt";"os";"path/filepath";"strings";"testing")

func vlanMoveFixture(t *testing.T)(*Engine,Config){
 e:=kernelEngine(t)
 mustRun(t,cmd("ip","link","add","eth1","type","dummy"));mustRun(t,cmd("ip","link","set","eth1","up"))
 c:=fixtureKernelConfig();c.VLANs[0].Label="Provider trunk";c.VLANs[0].AutoInterface=true
 c.Addresses[0].CIDR="192.168.20.9/24";c.Addresses=append(c.Addresses,Address{Interface:"eth0.10",CIDR:"192.168.20.1/24"})
 c.Addresses=append(c.Addresses,Address{Interface:"eth0",CIDR:"10.10.0.1/30"})
 c.Routes=append(c.Routes,Route{Destination:"100.64.0.0/10",Gateway:"10.10.0.2",Interface:"eth0",Metric:100})
 c.PolicyTables=[]PolicyTable{{ID:100,Name:"Provider",Gateway:"192.168.20.2",Interface:"eth0.10",Metric:100}}
 c.PolicyRules=[]PolicyRule{{Name:"Client routing",TableID:100,Ingress:"eth0",Sources:[]string{"100.64.0.0/10"},Destinations:[]string{"0.0.0.0/0"},Priority:10}}
 c.SourceNATRules=[]SourceNATRule{{Name:"Clients",Sources:[]string{"100.64.0.0/10"},Ingress:"eth0",Egress:[]string{"eth0.10"},PublicIP:"95.214.212.100"}}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e)
 mustRun(t,cmd("ip","link","set","dev","eth0.10","mtu","1400"));mustRun(t,cmd("sysctl","-w","net/ipv4/conf/eth0.10/arp_ignore=2"))
 e.Run=func(command Command)(string,error){out,err:=execute(command);if err!=nil {return out,fmt.Errorf("%v: %w",command.Args,err)};return out,nil}
 return e,copyVRFConfig(e.Current)
}
func movedVLANConfig(c Config)Config {c=copyVRFConfig(c);c.VLANs[0].Parent="eth1";c.VLANs[0].AutoInterface=false;return c}
func assertMovedVLAN(t *testing.T,parent string){
 t.Helper();links,err:=readMoveLinks(execute);if err!=nil {t.Fatal(err)};found:=false
 for _,link:=range links {if link.Name=="eth0.10" {found=true;if link.Parent!=parent||link.MTU!=1400||link.Alias!="Provider trunk" {t.Fatal(link)}}};if !found {t.Fatal("VLAN missing")}
 actualMAC,parentMAC:="","";for _,link:=range links {if link.Name=="eth0.10" {actualMAC=link.MAC};if link.Name==parent {parentMAC=link.MAC}};if actualMAC!=parentMAC {t.Fatal("VLAN retained a different network card's inherited MAC",actualMAC,parentMAC)}
 if out:=mustRun(t,cmd("ip","-4","addr","show","dev","eth0.10"));!strings.Contains(out,"192.168.20.1/24") {t.Fatal(out)}
 if out:=mustRun(t,cmd("ip","route","get","203.0.113.1","from","100.64.0.1","iif","eth0","mark",policyMark(100)));!strings.Contains(out,"dev eth0.10") {t.Fatal(out)}
 if value:=strings.TrimSpace(mustRun(t,cmd("sysctl","-n","net/ipv4/conf/eth0.10/arp_ignore")));value!="2" {t.Fatal("kernel tuning lost",value)}
 if out:=mustRun(t,cmd("ip","route","get","192.168.20.2"));!strings.Contains(out,"src 192.168.20.9") {t.Fatal("primary IPv4 address order changed",out)}
}
func TestKernelVLANParentMoveAndRollback(t *testing.T){
 e,c:=vlanMoveFixture(t);next:=movedVLANConfig(c)
 before:=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable));rules:=mustRun(t,cmd("ip","-j","rule","show"))
 if _,err:=e.apply(next);err!=nil {t.Fatal(err)};assertMovedVLAN(t,"eth1")
 if out:=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable));out!=before {t.Fatal("Source NAT changed during move")}
 if out:=mustRun(t,cmd("ip","-j","rule","show"));out!=rules {t.Fatal("routing rules changed during move")}
 if err:=e.rollbackLocked();err!=nil {t.Fatal(err)};assertMovedVLAN(t,"eth0")
 if _,err:=e.apply(next);err!=nil {t.Fatal(err)};keepForTest(t,e);next=copyVRFConfig(e.Current)
 if plan,err:=e.plan(next);err!=nil||len(plan.Steps)!=0 {t.Fatal("moved VLAN is not idempotent",plan,err)}
 restart:=&Engine{Dir:e.Dir,Current:e.Current,Run:execute};if err:=restart.restoreManaged();err!=nil {t.Fatal(err)};assertMovedVLAN(t,"eth1")
}
func TestKernelVLANParentFailureRestoresOriginal(t *testing.T){
 e,c:=vlanMoveFixture(t);next:=movedVLANConfig(c)
 for _,failure:=range []string{"create","sysctl","address","route"} {
  failed:=false
  injected:=func(command Command)(string,error){
   a:=strings.Join(command.Args," ");match:=failure=="create"&&strings.HasPrefix(a,"ip link add link eth1 ")||failure=="sysctl"&&strings.HasPrefix(a,"sysctl -w net/ipv4/conf/eth0.10/")||failure=="address"&&strings.HasPrefix(a,"ip addr add ")||failure=="route"&&strings.HasPrefix(a,"ip -4 route replace ")
   if !failed&&match {failed=true;return "",errors.New("injected move failure")};return execute(command)
  }
  e.Run=func(command Command)(string,error){if command.VLANMove!=nil {return "",executeVLANMove(*command.VLANMove,injected)};return execute(command)}
  if _,err:=e.apply(next);err==nil||!strings.Contains(err.Error(),"original parent was restored") {t.Fatal(failure,"failure not recovered",err)}
  if !failed||e.Pending!=nil {t.Fatal("failure did not complete rollback",failure)};assertMovedVLAN(t,"eth0")
 }
}
func TestKernelVLANParentMoveProtections(t *testing.T){
 e,c:=vlanMoveFixture(t);next:=movedVLANConfig(c)
 mustRun(t,cmd("ip","addr","add","111.1.1.30/24","dev","eth0.10"))
 if _,err:=e.plan(next);err==nil||!strings.Contains(err.Error(),"management") {t.Fatal("management VLAN move accepted",err)}
 mustRun(t,cmd("ip","addr","del","111.1.1.30/24","dev","eth0.10"));mustRun(t,cmd("ip","link","add","link","eth1","name","other10","type","vlan","id","10"))
 if _,err:=e.plan(next);err==nil||!strings.Contains(err.Error(),"already has") {t.Fatal("duplicate VLAN ID accepted",err)}
 mustRun(t,cmd("ip","link","del","other10"));mustRun(t,cmd("ip","link","set","eth1","down"))
 if _,err:=e.plan(next);err==nil||!strings.Contains(err.Error(),"enable the destination") {t.Fatal("disabled destination accepted",err)}
 mustRun(t,cmd("ip","link","set","eth1","up"));mustRun(t,cmd("ip","route","add","198.18.0.0/16","dev","eth0.10","proto","99"))
 if _,err:=e.plan(next);err==nil||!strings.Contains(err.Error(),"unmanaged") {t.Fatal("unmanaged route discarded",err)}
 assertMovedVLAN(t,"eth0")
}
func TestKernelVLANParentMoveVRF(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","eth1","type","dummy"));mustRun(t,cmd("ip","link","set","eth1","up"))
 c:=vrfFixture();c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="eth0.20"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(e.Current);c.VRFClients[0].SteeringEnabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(e.Current);c.VLANs[1].Parent="eth1"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","get","203.0.113.1","from","198.51.100.2","iif","eth0.10"));!strings.Contains(out,"dev eth0.20") {t.Fatal(out)}
 raw:=mustRun(t,cmd("ip","-j","link","show","dev","eth0.20"));var links []runtimeLink;if json.Unmarshal([]byte(raw),&links)!=nil||len(links)!=1||links[0].Master!="vrf-ogero" {t.Fatal(raw)}
 if err:=e.rollbackLocked();err!=nil {t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","get","203.0.113.1","from","198.51.100.2","iif","eth0.10"));!strings.Contains(out,"dev eth0.20") {t.Fatal(out)}
}
func TestKernelVLANParentMoveClientIngress(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","eth1","type","dummy"));mustRun(t,cmd("ip","link","set","eth1","up"))
 c:=vrfFixture();c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="eth0.20"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(e.Current);c.VRFClients[0].SteeringEnabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(e.Current);c.VLANs[0].Parent="eth1"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","get","203.0.113.1","from","198.51.100.2","iif","eth0.10"));!strings.Contains(out,"dev eth0.20") {t.Fatal("ingress rule stopped matching after interface recreation",out)}
 if err:=e.rollbackLocked();err!=nil {t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","get","203.0.113.1","from","198.51.100.2","iif","eth0.10"));!strings.Contains(out,"dev eth0.20") {t.Fatal(out)}
}
func TestKernelVLANParentMoveDisabled(t *testing.T){
 e,c:=vlanMoveFixture(t);c.VLANs[0].Disabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=movedVLANConfig(e.Current)
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e)
 if kernelInterfaceUp(t,"eth0.10") {t.Fatal("moving enabled a disabled VLAN")}
 c=copyVRFConfig(e.Current);c.VLANs[0].Disabled=false
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);assertMovedVLAN(t,"eth1")
}
func TestKernelVLANParentCrashRecovery(t *testing.T){
 e,c:=vlanMoveFixture(t);next:=movedVLANConfig(c)
 for _,stage:=range []string{"delete","create","address","route"} {
  interrupted:=false
  e.Run=func(command Command)(string,error){
   if command.VLANMove==nil {return execute(command)}
   return "",executeVLANMove(*command.VLANMove,func(inner Command)(string,error){
    out,err:=execute(inner);args:=strings.Join(inner.Args," ")
    match:=stage=="delete"&&args=="ip link delete dev eth0.10"||stage=="create"&&strings.HasPrefix(args,"ip link add link eth1 ")||stage=="address"&&strings.HasPrefix(args,"ip addr add ")||stage=="route"&&strings.HasPrefix(args,"ip -4 route replace ")
    if err==nil&&!interrupted&&match {interrupted=true;panic("simulated process exit")};return out,err
   })
  }
  func(){defer func(){if recover()==nil {t.Fatal("crash simulation did not interrupt apply",stage)}}();_,_=e.apply(next)}()
  data,err:=os.ReadFile(filepath.Join(e.Dir,"pending.json"));if err!=nil {t.Fatal(err)};var journal Journal;if err=json.Unmarshal(data,&journal);err!=nil {t.Fatal(err)}
  if !interrupted||len(journal.Undo)!=1||journal.Undo[0].VLANMove==nil||!journal.Undo[0].VLANMove.Recover {t.Fatal("migration snapshot was not durably journaled before deletion",stage)}
  restart:=&Engine{Dir:e.Dir,Current:c,Pending:&journal,Run:execute};if err:=restart.rollbackLocked();err!=nil {t.Fatal(stage,err)};assertMovedVLAN(t,"eth0");e=restart
 }
}
func TestKernelVLANParentMoveWithFirewallProtection(t *testing.T){
 e,c:=vlanMoveFixture(t)
 c.FirewallRules=[]FirewallRule{{Name:"Drop QUIC",Protocol:"udp",DestinationPort:443}}
 c.ForwardingGuards=[]ForwardingGuard{{Name:"Keep client egress",Ingress:"eth0",Egress:"eth0.10",Destination:"203.0.113.0/24"}}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(e.Current)
 before:=mustRun(t,cmd("nft","-s","list","table","inet",guardTableName))
 next:=movedVLANConfig(c);plan,err:=e.plan(next);if err!=nil {t.Fatal("unchanged guard refresh blocked migration",err)}
 if len(plan.Steps)!=2||plan.Steps[0].Description!="Protect forwarding before network changes"||plan.Steps[1].Do.VLANMove==nil {t.Fatal("protection does not precede migration",plan.Steps)}
 if _,err=e.apply(next);err!=nil {t.Fatal(err)};assertMovedVLAN(t,"eth1")
 if out:=mustRun(t,cmd("nft","-s","list","table","inet",guardTableName));out!=before {t.Fatal("firewall protection changed during VLAN move")}
 if err=e.rollbackLocked();err!=nil {t.Fatal(err)};assertMovedVLAN(t,"eth0")
 // Actual network edits and changed firewall policy still need a separate apply.
 next=movedVLANConfig(c);next.Routes[0].Gateway="192.168.20.3"
 if _,err=e.plan(next);err==nil||!strings.Contains(err.Error(),"other pending") {t.Fatal("unrelated route edit was accepted",err)}
 next=movedVLANConfig(c);next.FirewallRules[0].Disabled=true
 if _,err=e.plan(next);err==nil||!strings.Contains(err.Error(),"other pending") {t.Fatal("firewall policy edit was accepted",err)}
}
func TestKernelVLANParentMovePreservesCustomMAC(t *testing.T){
 e,c:=vlanMoveFixture(t);custom:="02:00:00:22:61:01";mustRun(t,cmd("ip","link","set","dev","eth0.10","address",custom))
 next:=movedVLANConfig(c);plan,err:=e.plan(next);if err!=nil {t.Fatal(err)}
 if len(plan.Steps)!=1||plan.Steps[0].Do.VLANMove.TargetMAC!=custom {t.Fatal("custom MAC was replaced in plan")}
 if _,err=e.apply(next);err!=nil {t.Fatal(err)}
 links,err:=readMoveLinks(execute);if err!=nil {t.Fatal(err)};for _,link:=range links {if link.Name=="eth0.10"&&link.MAC!=custom {t.Fatal("custom MAC lost on move")}}
 if err=e.rollbackLocked();err!=nil {t.Fatal(err)}
 links,err=readMoveLinks(execute);if err!=nil {t.Fatal(err)};for _,link:=range links {if link.Name=="eth0.10"&&link.MAC!=custom {t.Fatal("custom MAC lost on rollback")}}
}

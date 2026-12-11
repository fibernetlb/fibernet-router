package main

import("strings";"testing")

func TestEthernetVRFProviderValidation(t *testing.T){
 c:=combinedNATFixture();c.VLANs=nil;c.Interfaces=[]InterfaceState{{Name:"wan0",VRF:"vrf-farahnet"}};c.SourceNATRules[0].Egress=[]string{"wan0"}
 if err:=validate(c);err!=nil {t.Fatal(err)}
 c.PolicyTables=[]PolicyTable{{ID:100,Interface:"wan0"}}
 if validateVRFs(c)==nil {t.Fatal("VRF Ethernet accepted for main-table policy")}
 c=vrfFixture();c.VLANs=c.VLANs[:1];c.Interfaces=[]InterfaceState{{Name:"wan0",VRF:"vrf-ogero"}};c.Addresses[1].Interface="wan0";c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="wan0"
 if err:=validate(c);err!=nil {t.Fatal(err)}
 routes,_:=clientObjects(c);if routes["1101/0.0.0.0/0"].Interface!="wan0" {t.Fatal(routes)}
 c.Interfaces[0].Disabled=true;routes,_=clientObjects(c);if _,ok:=routes["1101/0.0.0.0/0"];ok {t.Fatal("disabled Ethernet generated default")}
 c.Interfaces[0].VRF="missing";if validate(c)==nil {t.Fatal("unknown VRF accepted")}
}

func TestKernelEthernetVRFLifecycle(t *testing.T){
 e:=kernelEngine(t)
 c:=Config{Interfaces:[]InterfaceState{{Name:"eth0"}},Addresses:[]Address{{Interface:"eth0",CIDR:"192.0.2.1/30"}}}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e)
 c=copyVRFConfig(c);c.VRFs=[]VRF{{Name:"vrf-port",Table:1105}};c.Interfaces[0].VRF="vrf-port"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","show","table","1105"));!strings.Contains(out,"192.0.2.0/30") {t.Fatal(out)}
 if err:=e.rollbackLocked();err!=nil {t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","show","table","main"));!strings.Contains(out,"192.0.2.0/30") {t.Fatal("rollback lost connected route",out)}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 if p,err:=e.plan(c);err!=nil||len(p.Steps)!=0 {t.Fatal("not idempotent",p,err)}
 // Simulate a reboot: the Ethernet port survives while its VRF disappears.
 mustRun(t,cmd("ip","link","set","dev","eth0","nomaster"));mustRun(t,cmd("ip","route","flush","table","1105"));mustRun(t,cmd("ip","link","delete","dev","vrf-port"))
 restarted:=&Engine{Dir:e.Dir,Current:e.Current,Run:execute};if err:=restarted.restoreManaged();err!=nil {t.Fatal(err)};e=restarted
 if out:=mustRun(t,cmd("ip","-j","link","show","dev","eth0"));!strings.Contains(out,`"master":"vrf-port"`) {t.Fatal(out)}
 // Removing an owned assignment detaches the port before deleting the VRF.
 c.Interfaces=nil;c.VRFs=nil
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","show","table","main"));!strings.Contains(out,"192.0.2.0/30") {t.Fatal(out)}
 if err:=e.rollbackLocked();err!=nil {t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","-j","link","show","dev","eth0"));!strings.Contains(out,`"master":"vrf-port"`) {t.Fatal("detach rollback",out)}
}

func TestKernelEthernetVRFProtection(t *testing.T){
 e:=kernelEngine(t);c:=Config{VRFs:[]VRF{{Name:"vrf-port",Table:1105}},Interfaces:[]InterfaceState{{Name:"eth0",VRF:"vrf-port"}}}
 mustRun(t,cmd("ip","link","add","link","eth0","name","eth0.10","type","vlan","id","10"));mustRun(t,cmd("ip","addr","add","111.1.1.30/24","dev","eth0.10"))
 if _,err:=e.plan(c);err==nil||!strings.Contains(err.Error(),"management") {t.Fatal("management parent move accepted",err)}
 mustRun(t,cmd("ip","link","delete","dev","eth0.10"));mustRun(t,cmd("ip","link","add","br0","type","bridge"));mustRun(t,cmd("ip","link","set","dev","eth0","master","br0"))
 if _,err:=e.plan(c);err==nil||!strings.Contains(err.Error(),"owner") {t.Fatal("unmanaged master adopted",err)}
 mustRun(t,cmd("ip","link","set","dev","eth0","nomaster"));mustRun(t,cmd("ip","addr","add","192.0.2.1/30","dev","eth0"));mustRun(t,cmd("ip","route","add","203.0.113.0/24","via","192.0.2.2","dev","eth0"))
 if _,err:=e.plan(c);err==nil||!strings.Contains(err.Error(),"non-connected") {t.Fatal("active routes lost on move",err)}
}

func TestKernelEthernetVRFClientDefault(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","wan0","type","dummy"));mustRun(t,cmd("ip","link","set","wan0","up"))
 c:=vrfFixture();c.VLANs=c.VLANs[:1];c.Interfaces=[]InterfaceState{{Name:"wan0",VRF:"vrf-ogero"}};c.Addresses[1].Interface="wan0";c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="wan0"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c);c.VRFClients[0].SteeringEnabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 if out:=mustRun(t,cmd("ip","route","get","203.0.113.1","from","198.51.100.2","iif","eth0.10"));!strings.Contains(out,"dev wan0") {t.Fatal(out)}
 c.Interfaces[0].Disabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 if out:=mustRun(t,cmd("ip","route","show","table","1101","proto","244"));strings.Contains(out,"default") {t.Fatal("disabled Ethernet retained default",out)}
 c.Interfaces[0].Disabled=false
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e)
 if out:=mustRun(t,cmd("ip","route","get","203.0.113.1","from","198.51.100.2","iif","eth0.10"));!strings.Contains(out,"dev wan0") {t.Fatal(out)}
}

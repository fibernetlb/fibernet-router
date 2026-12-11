package main
import("testing";"strings")

func TestVRFPreparedOverlapAndStaticValidation(t *testing.T){
 c:=vrfFixture();c.VRFs=append(c.VRFs,VRF{Name:"vrf-other",Table:1102});other:=c.VRFClients[0];other.Name="Other";other.VRF="vrf-other";other.Priority=11010;c.VRFClients=append(c.VRFClients,other)
 if err:=validateVRFClients(c);err!=nil{t.Fatal("prepared alternative rejected",err)}
 c.VRFClients[0].SteeringEnabled=true;c.VRFClients[1].SteeringEnabled=true;if validateVRFClients(c)==nil{t.Fatal("overlapping enabled alternatives accepted")}
 c.VRFClients[1].SteeringEnabled=false;if err:=validateVRFClients(c);err!=nil{t.Fatal("disabled alternative rejected",err)}
 c=vrfFixture();c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="eth0.20";if err:=validateVRFClients(c);err!=nil{t.Fatal(err)}
 c.VRFClients[0].DefaultInterface="eth0.10";if validateVRFClients(c)==nil{t.Fatal("main egress accepted for VRF default")}
 c.VRFClients[0].DefaultInterface="eth0.20";c.VRFClients[0].DefaultGateway="203.0.113.2";if validateVRFClients(c)==nil{t.Fatal("off-link gateway accepted")}
}

func TestKernelVRFStaticDefaultLifecycle(t *testing.T){
 e:=kernelEngine(t);c:=vrfFixture();c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="eth0.20"
 c.VRFClients[0].SteeringEnabled=true;if _,err:=e.plan(c);err==nil{t.Fatal("static steering enabled before preparation")};c.VRFClients[0].SteeringEnabled=false
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 if p,err:=e.plan(c);err!=nil||len(p.Steps)!=0{t.Fatalf("static default reconciliation %+v %v",p.Steps,err)}
 c.VRFClients[0].SteeringEnabled=true;if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 if out:=mustRun(t,cmd("ip","route","get","203.0.113.1","from","198.51.100.2","iif","eth0.10"));!strings.Contains(out,"dev eth0.20"){t.Fatal(out)}
 if p,err:=e.plan(c);err!=nil||len(p.Steps)!=0{t.Fatalf("enabled static reconciliation %+v %v",p.Steps,err)}
 c.VRFClients[0].DefaultGateway="192.0.2.3";if _,err:=e.plan(c);err==nil{t.Fatal("active default edited without disabling")};c.VRFClients[0].DefaultGateway="192.0.2.2"
 c.VRFClients[0].SteeringEnabled=false;if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 c.VRFClients=nil;if _,err:=e.apply(c);err!=nil{t.Fatal(err)}
 out:=mustRun(t,cmd("ip","route","show","table","1101"));if strings.Contains(out,"proto 244"){t.Fatal("managed routes leaked",out)};if !strings.Contains(out,"unreachable default"){t.Fatal("barrier removed",out)}
 if err:=e.rollbackLocked();err!=nil{t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","show","table","1101"));!strings.Contains(out,"default via 192.0.2.2"){t.Fatal("static default not restored",out)}
 // Restore missing routes after restart without changing saved steering.
 mustRun(t,cmd("ip","route","flush","table","1101","proto","244"));restart:=&Engine{Dir:e.Dir,Current:e.Current,Run:execute};if err:=restart.restoreManaged();err!=nil{t.Fatal(err)}
 if out:=mustRun(t,cmd("ip","route","show","table","1101"));!strings.Contains(out,"default via 192.0.2.2"){t.Fatal(out)}
}

func TestDisabledStaticTransportRetainsPreparedPolicy(t *testing.T) {
 c:=vrfFixture()
 c.VRFClients[0].DefaultGateway="192.0.2.2"
 c.VRFClients[0].DefaultInterface="eth0.20"
 for i:=range c.VLANs {if c.VLANs[i].Name=="eth0.20" {c.VLANs[i].Disabled=true}}
 if err:=validateVRFClients(c);err!=nil {t.Fatal("disabled transport with disabled steering rejected",err)}
 routes,rules:=clientObjects(c)
 if len(rules)!=0 {t.Fatal("disabled client steering generated rules")}
 found:=false
 for _,r:=range routes {if r.Prefix=="0.0.0.0/0"&&r.Interface=="eth0.20"&&r.Gateway=="192.0.2.2" {found=true}}
 if found {t.Fatal("disabled transport generated an active static default")}
 if c.VRFClients[0].DefaultGateway!="192.0.2.2" {t.Fatal("saved default gateway was lost")}
 c.VRFClients[0].SteeringEnabled=true
 if err:=validateVRFClients(c);err!=nil {t.Fatal("saved steering intent on disabled VLAN rejected",err)}
 _,rules=clientObjects(c);if len(rules)!=0 {t.Fatal("steering activated on disabled transport")}
 c.VRFClients[0].SteeringEnabled=false
 c.VLANs=nil
 if validateVRFClients(c)==nil {t.Fatal("missing static transport accepted")}
}

func TestKernelDisableStaticTransport(t *testing.T) {
 e:=kernelEngine(t);c:=vrfFixture()
 c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="eth0.20"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 c.VRFClients[0].SteeringEnabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 c.VRFClients[0].SteeringEnabled=false
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 for i:=range c.VLANs {if c.VLANs[i].Name=="eth0.20" {c.VLANs[i].Disabled=true}}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 if kernelInterfaceUp(t,"eth0.20") {t.Fatal("VLAN is still up")}
 if p,err:=e.plan(c);err!=nil||len(p.Steps)!=0 {t.Fatalf("disabled reconciliation %+v %v",p.Steps,err)}
 if err:=e.restoreManaged();err!=nil {t.Fatal("restore disabled config",err)}
 if kernelInterfaceUp(t,"eth0.20") {t.Fatal("restore enabled disabled VLAN")}
 for i:=range c.VLANs {if c.VLANs[i].Name=="eth0.20" {c.VLANs[i].Disabled=false}}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 c.VRFClients[0].SteeringEnabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)}
 if !kernelInterfaceUp(t,"eth0.20") {t.Fatal("VLAN did not re-enable")}
}

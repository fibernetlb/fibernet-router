package main

import("testing";"strings")

func vlanPolicyFixture() Config {
 c:=vrfFixture();c.VRFs=nil;c.VRFClients=nil;c.VLANs[1].VRF=""
 c.Routes=append(c.Routes,Route{Destination:"198.18.0.0/24",Gateway:"192.0.2.2",Interface:"eth0.20",Metric:100})
 c.PolicyTables=[]PolicyTable{{ID:100,Name:"Provider",Gateway:"192.0.2.2",Interface:"eth0.20",Metric:100}}
 c.PolicyRules=[]PolicyRule{{Name:"Provider",TableID:100,Sources:[]string{"198.51.100.0/24"},Ingress:"eth0.10",Destinations:[]string{"198.19.0.0/24"},Priority:10}}
 return c
}
func setTestVLAN(c *Config,name string,disabled bool){for i:=range c.VLANs {if c.VLANs[i].Name==name {c.VLANs[i].Disabled=disabled}}}
func assertReconciled(t *testing.T,e *Engine,c Config){t.Helper();if p,err:=e.plan(c);err!=nil||len(p.Steps)!=0 {t.Fatalf("reconciliation %+v %v",p.Steps,err)}}
func TestKernelVLANDependenciesPolicyAndStatic(t *testing.T){
 e:=kernelEngine(t);c:=vlanPolicyFixture()
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 setTestVLAN(&c,"eth0.20",true)
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)}
 if err:=e.rollbackLocked();err!=nil {t.Fatal(err)}
 if !kernelInterfaceUp(t,"eth0.20") {t.Fatal("rollback left link down")}
 if out:=mustRun(t,cmd("ip","route","show","table","100"));!strings.Contains(out,"default via 192.0.2.2") {t.Fatal("rollback lost default",out)}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 if c.PolicyTables[0].Disabled||c.PolicyRules[0].Disabled||c.Routes[1].Disabled {t.Fatal("saved switches changed")}
 if kernelInterfaceUp(t,"eth0.20") {t.Fatal("egress remains up")}
 if out:=mustRun(t,cmd("ip","route","show","table","100"));strings.TrimSpace(out)!="" {t.Fatal("disabled egress retains routes",out)}
 if out:=mustRun(t,cmd("ip","route","show","exact","198.18.0.0/24"));strings.TrimSpace(out)!="" {t.Fatal("static route remains active",out)}
 assertReconciled(t,e,c)
 if err:=e.restoreManaged();err!=nil {t.Fatal(err)};assertReconciled(t,e,c)
 setTestVLAN(&c,"eth0.20",false)
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
 if out:=mustRun(t,cmd("ip","route","show","table","100"));!strings.Contains(out,"default via 192.0.2.2") {t.Fatal("policy did not resume",out)}
 if out:=mustRun(t,cmd("ip","route","show","exact","198.18.0.0/24"));!strings.Contains(out,"192.0.2.2") {t.Fatal("static route did not resume",out)}
 // Keep a second active rule to verify partial NFT updates as well as the
 // transition to an empty ruleset.
 c.PolicyRules=append(c.PolicyRules,PolicyRule{Name:"Other ingress",TableID:100,Sources:[]string{"198.51.100.0/24"},Ingress:"eth0",Destinations:[]string{"203.0.113.0/24"},Priority:20})
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 // An ingress-only suspension must remove packet selection without removing
 // the independently enabled egress table.
 setTestVLAN(&c,"eth0.10",true)
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
 if len(activePolicy(c))!=1 {t.Fatal("wrong active policy count")}
 if out:=mustRun(t,cmd("nft","list","table","inet",policyTableName));strings.Contains(out,`iifname "eth0.10"`)||!strings.Contains(out,`iifname "eth0"`) {t.Fatal("partial suspension did not update packet marks",out)}
 setTestVLAN(&c,"eth0.10",false)
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
 if out:=mustRun(t,cmd("ip","route","show","exact","198.51.100.0/24"));!strings.Contains(out,"10.10.0.2") {t.Fatal("ingress return route did not resume",out)}
 // A manually disabled dependency stays disabled across VLAN toggles.
 c.PolicyTables[0].Disabled=true;c.PolicyRules[0].Disabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 setTestVLAN(&c,"eth0.20",true);if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 setTestVLAN(&c,"eth0.20",false);if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
 if out:=mustRun(t,cmd("ip","route","show","table","100"));strings.TrimSpace(out)!="" {t.Fatal("manually disabled table resumed",out)}
}
func TestKernelVLANDependenciesVRF(t *testing.T){
 e:=kernelEngine(t);c:=vrfFixture();c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="eth0.20"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 c.VRFClients[0].SteeringEnabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 for _,name:=range []string{"eth0.20","eth0.10"} {
  setTestVLAN(&c,name,true)
  if _,err:=e.apply(c);err!=nil {t.Fatal(name,err)};keepForTest(t,e);c=copyVRFConfig(c)
  if !c.VRFClients[0].SteeringEnabled {t.Fatal("saved steering intent lost")}
  if out:=mustRun(t,cmd("ip","-4","rule","show"));strings.Contains(out,"11000:")||strings.Contains(out,"11001:") {t.Fatal("steering remains active",out)}
  assertReconciled(t,e,c);if err:=e.restoreManaged();err!=nil {t.Fatal(err)};assertReconciled(t,e,c)
  setTestVLAN(&c,name,false)
  if _,err:=e.apply(c);err!=nil {t.Fatal(name,err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
  if out:=mustRun(t,cmd("ip","-4","rule","show"));!strings.Contains(out,"11001:") {t.Fatal("steering did not resume",out)}
 }
}
func TestVLANLearnedDefaultSuspension(t *testing.T){
 c:=vrfFixture();c.VRFClients[0].SteeringEnabled=true
 if !clientSteeringActive(c,c.VRFClients[0]) {t.Fatal("enabled BGP transport inactive")}
 setTestVLAN(&c,"eth0.20",true)
 if clientSteeringActive(c,c.VRFClients[0]) {t.Fatal("disabled BGP transport active")}
 _,owned:=clientOwnedObjects(c);if len(owned)==0 {t.Fatal("legacy rules lost ownership")}
 _,active:=clientObjects(c);if len(active)!=0 {t.Fatal("suspended BGP transport generated rules")}
}

func TestKernelVLANDependenciesInitiallyDisabled(t *testing.T){
 e:=kernelEngine(t);c:=vlanPolicyFixture()
 setTestVLAN(&c,"eth0.20",true);setTestVLAN(&c,"eth0.10",true)
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
 if err:=e.restoreManaged();err!=nil {t.Fatal(err)};assertReconciled(t,e,c)
 for _,name:=range []string{"eth0.20","eth0.10"} {setTestVLAN(&c,name,false)}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
 for _,name:=range []string{"eth0.20","eth0.10"} {setTestVLAN(&c,name,true)}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)}
 if err:=e.rollbackLocked();err!=nil {t.Fatal(err)}
 if !kernelInterfaceUp(t,"eth0.20")||!kernelInterfaceUp(t,"eth0.10") {t.Fatal("rollback failed to restore both VLANs")}
 assertReconciled(t,e,e.Current)
}
func TestVLANForwardingIntentPreserved(t *testing.T){
 c:=vlanPolicyFixture();before:=forwardingWanted(c)
 setTestVLAN(&c,"eth0.20",true)
 if forwardingWanted(c)!=before {t.Fatal("link suspension changed global forwarding")}
 if e:=(&Engine{Current:vlanPolicyFixture(),ManageFRR:true});e.frrNeedsReload(c) {t.Fatal("link suspension reloads FRR")}
}

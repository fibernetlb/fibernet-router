package main

import("encoding/json";"os";"testing")

// Explicit read-only planning audit: never call apply or execute a plan here.
func TestLiveVLANParentPlansReadOnly(t *testing.T){
 path:=os.Getenv("NATDECK_LIVE_VLAN_PLAN_CONFIG");if path=="" {t.Skip("explicit live read-only audit only")}
 data,err:=os.ReadFile(path);if err!=nil {t.Fatal(err)};var c Config;if err=json.Unmarshal(data,&c);err!=nil {t.Fatal(err)}
 e:=&Engine{Dir:"/var/lib/natdeck",Current:c,Run:execute,ManageFRR:true}
 for index,v:=range c.VLANs {if v.Parent!="enp130s0f1" {continue};next:=copyVRFConfig(c);next.VLANs[index].Parent="enp130s0f0";next.VLANs[index].AutoInterface=false
  plan,err:=e.plan(next);if err!=nil {t.Errorf("VLAN %s: %v",v.Name,err);continue}
  moves:=0;for _,step:=range plan.Steps {if step.Do.VLANMove!=nil {moves++}}
  if moves!=1 {t.Errorf("VLAN %s: expected one move, got %d",v.Name,moves)} else {t.Logf("VLAN %s: read-only move plan passed",v.Name)}
 }
 after,err:=os.ReadFile(path);if err!=nil||string(after)!=string(data) {t.Fatal("saved configuration changed during read-only audit")}
}

package main
import("testing";"os";"encoding/json";"path/filepath")
func TestPrepareVLANDependencyReview(t *testing.T){
 dir:=os.Getenv("NATDECK_VLAN_REVIEW_DIR");if dir=="" {t.Skip("explicit read-only production review required")}
 b,err:=os.ReadFile("/var/lib/natdeck/config.json");if err!=nil {t.Fatal(err)}
 var c Config;if err=json.Unmarshal(b,&c);err!=nil {t.Fatal(err)}
 e:=&Engine{Dir:"/var/lib/natdeck",Current:c,Run:execute,ManageFRR:true}
 p,err:=e.plan(c);if err!=nil {t.Fatal("current config",err)}
 report:=map[string]any{"currentPlan":publicPlan(p)};toggles:=map[string]any{}
 for i,v:=range c.VLANs {next:=copyVRFConfig(c);next.VLANs[i].Disabled=!v.Disabled;p,err=e.plan(next);if err!=nil {t.Fatalf("toggle %s: %v",v.Name,err)};toggles[v.Name]=map[string]any{"proposedDisabled":next.VLANs[i].Disabled,"steps":len(p.Steps)}}
 report["togglePlans"]=toggles
 b,err=json.MarshalIndent(report,"","  ");if err!=nil {t.Fatal(err)}
 if err=os.WriteFile(filepath.Join(dir,"production-review.public.json"),b,0600);err!=nil {t.Fatal(err)}
 t.Logf("Validated %d VLAN toggle plans without applying",len(toggles))
}

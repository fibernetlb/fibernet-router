package main

import("testing";"os";"encoding/json";"fmt")

func TestReviewNATSelectorOwnerSavedState(t *testing.T){
 if os.Getenv("NATDECK_REVIEW_NAT_SELECTOR_OWNER")!="1"{t.Skip("explicit read-only saved-state review required")}
 raw,err:=os.ReadFile("/var/lib/natdeck/config.json");if err!=nil{t.Fatal(err)};var c Config;if err=json.Unmarshal(raw,&c);err!=nil{t.Fatal(err)}
 e:=&Engine{Dir:"/var/lib/natdeck",Current:c,Run:execute};plan,err:=e.plan(c);if err!=nil{t.Fatal(err)}
 for _,step:=range plan.Steps{if step.Description!="Protect forwarding before network changes"{t.Fatal("unexpected reconciliation",step.Description)}}
 fmt.Println("READ-ONLY PASS: saved Source NAT next-hop and Destination NAT selectors coexist; no route, NAT, BGP or interface changes required")
}

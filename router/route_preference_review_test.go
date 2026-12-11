package main
import("testing";"context";"time";"os";"encoding/json";"fmt")
func TestReviewSpecificRoutePreferenceProductionReadOnly(t *testing.T){
 if os.Getenv("NATDECK_REVIEW_SPECIFIC_ROUTES")!="1"{t.Skip("explicit read-only production review required")}
 raw,err:=os.ReadFile("/var/lib/natdeck/config.json");if err!=nil{t.Fatal(err)};var old Config;if err=json.Unmarshal(raw,&old);err!=nil{t.Fatal(err)};if old.PreferMainSpecificRoutes{t.Fatal("preference already enabled")}
 next:=old;next.PreferMainSpecificRoutes=true;e:=&Engine{Dir:"/var/lib/natdeck",Current:old,Run:execute}
 plan,err:=e.plan(next);if err!=nil{t.Fatal(err)};descriptions:=[]string{}
 for _,s:=range plan.Steps{descriptions=append(descriptions,s.Description);if s.Description!="Protect forwarding before network changes"&&s.Description!="Prefer specific main-table routes before provider and policy routing"{t.Fatal("unrelated runtime change",s.Description)}}
 start:=time.Now();ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel();routes,err:=natSpecificRoutes(ctx);if err!=nil{t.Fatal(err)};sock,err:=openNATConntrack(ctx);if err!=nil{t.Fatal(err)};defer sock.close();flows,err:=sock.dump();if err!=nil{t.Fatal(err)}
 compiled:=compileNATCleanup(old);selected,ambiguous:=0,0
 for _,f:=range flows{if ctx.Err()!=nil{t.Fatal(ctx.Err())};reset,amb:=natCleanupNeededWithRoutes(compiled,compiled,f,routes,false,true);if reset{selected++};if amb{ambiguous++}}
 if selected>5000{t.Fatalf("%d stale bindings exceed automatic reset limit",selected)}
 fmt.Printf("READ-ONLY: steps=%v; NAT bindings=%d; affected=%d; ambiguous=%d; elapsed=%s; no changes or deletions\n",descriptions,len(flows),selected,ambiguous,time.Since(start))
}

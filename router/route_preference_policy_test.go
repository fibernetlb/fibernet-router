package main
import("testing";"strings";"os";"encoding/json";"fmt")
func TestKernelSpecificPreferenceCoexistsWithOwnedPolicyTable(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=policyFixture();c.PolicyTables[0].ID=100;c.PolicyRules[0].TableID=100;c.Addresses=[]Address{{Interface:"eth0",CIDR:"192.168.20.1/24"}}
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 c=e.Current;c.PreferMainSpecificRoutes=true;if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 if _,err:=e.plan(e.Current);err!=nil{t.Fatal("unchanged owned table conflicts with route preference",err)}
 c=copyPolicyConfig(e.Current);c.PolicyRules[0].Destinations=append(c.PolicyRules[0].Destinations,"198.20.0.0/24")
 if _,err:=e.apply(c);err!=nil{t.Fatal("policy edit while preference enabled",err)};keepForTest(t,e)
 if err:=e.restoreManaged();err!=nil{t.Fatal("boot restoration",err)}
 c=e.Current;c.PreferMainSpecificRoutes=false;if _,err:=e.apply(c);err!=nil{t.Fatal("disable preference with policy table",err)};if err:=e.rollbackLocked();err!=nil{t.Fatal(err)}
 mustRun(t,cmd("ip","rule","add","priority","830","fwmark","0x4e440000/0xfffe0000","lookup","main","suppress_prefixlength","0","protocol","249"))
 if _,err:=e.plan(e.Current);err==nil||!strings.Contains(err.Error(),"conflicts with an existing policy rule"){t.Fatal("foreign overlapping mark was accepted",err)}
}
func TestReviewSpecificPreferenceOwnedPolicyPlan(t *testing.T){
 if os.Getenv("NATDECK_REVIEW_OWNED_PREFERENCE")!="1"{t.Skip("explicit read-only production review required")}
 raw,err:=os.ReadFile("/var/lib/natdeck/config.json");if err!=nil{t.Fatal(err)};var c Config;if err=json.Unmarshal(raw,&c);err!=nil{t.Fatal(err)};if !c.PreferMainSpecificRoutes{t.Fatal("expected active preference")}
 e:=&Engine{Dir:"/var/lib/natdeck",Current:c,Run:execute};plan,err:=e.plan(c);if err!=nil{t.Fatal(err)}
 for _,s:=range plan.Steps{if s.Description!="Protect forwarding before network changes"{t.Fatal("unexpected runtime change",s.Description)}}
 fmt.Println("READ-ONLY PASS: enabled route preference coexists with all saved policy tables; unchanged configuration requires no routing changes")
}

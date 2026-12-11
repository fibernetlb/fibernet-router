package main
import("testing";"encoding/json";"strings")
func TestClientRuleSourceKernelJSON(t *testing.T){
 for _,tc:=range []struct{raw,want string}{
 {`{"src":"185.139.12.252"}`,"185.139.12.252/32"},
 {`{"src":"185.139.12.252","srclen":32}`,"185.139.12.252/32"},
 {`{"src":"95.214.212.0","srclen":24}`,"95.214.212.0/24"},
 {`{"src":"0.0.0.0","srclen":0}`,"0.0.0.0/0"},
 {`{"src":"185.139.12.252/32"}`,"185.139.12.252/32"},
 } {
  var r struct {Source string `json:"src"`;Length *int `json:"srclen"`}
  if err:=json.Unmarshal([]byte(tc.raw),&r);err!=nil {t.Fatal(err)}
  if got:=canonicalClientRuleSource(r.Source,r.Length);got!=tc.want {t.Fatalf("%s: got %s want %s",tc.raw,got,tc.want)}
 }
}
func TestKernelVRFHostSourceIdempotence(t *testing.T){
 e:=kernelEngine(t);c:=vrfFixture()
 c.Routes[0].Destination="185.139.12.252/32";c.VRFClients[0].Sources=[]string{"185.139.12.252/32"}
 c.VRFClients[0].DefaultGateway="192.0.2.2";c.VRFClients[0].DefaultInterface="eth0.20"
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 c.VRFClients[0].SteeringEnabled=true
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c)
 for i:=0;i<3;i++ {assertReconciled(t,e,c);if _,err:=e.apply(c);err!=nil {t.Fatal("repeated apply",err)};keepForTest(t,e);c=copyVRFConfig(c)}
 for _,name:=range []string{"eth0.20","eth0.10"} {
  setTestVLAN(&c,name,true)
  if _,err:=e.apply(c);err!=nil {t.Fatal("disable",name,err)}
  if err:=e.rollbackLocked();err!=nil {t.Fatal(err)}
  assertReconciled(t,e,e.Current)
  if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
  if out:=mustRun(t,cmd("ip","-4","rule","show"));strings.Contains(out,"185.139.12.252") {t.Fatal("host rules not suspended",out)}
  setTestVLAN(&c,name,false)
  if _,err:=e.apply(c);err!=nil {t.Fatal("enable",name,err)};keepForTest(t,e);c=copyVRFConfig(c);assertReconciled(t,e,c)
  out:=mustRun(t,cmd("ip","-4","rule","show"));if strings.Count(out,"185.139.12.252")!=2 {t.Fatal("missing or duplicate host rules",out)}
 }
}

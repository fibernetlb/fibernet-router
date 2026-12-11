package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/netip"
 "net/http/httptest"
 "os"
 "path/filepath"
 "testing"
 "time"
)

func natCleanupFixture()Config{return Config{SourceNATRules:[]SourceNATRule{{Name:"old",Sources:[]string{"100.64.0.0/10"},Destinations:[]string{"0.0.0.0/0"},PublicIP:"95.214.212.100",Ingress:"lan0",Egress:[]string{"wan0"}}}}}
func natFlow(src,dst,public string)natCleanupFlow {return natCleanupFlow{Source:natIPv4(netip.MustParseAddr(src)),Destination:natIPv4(netip.MustParseAddr(dst)),Public:natIPv4(netip.MustParseAddr(public)),Protocol:6,SourcePort:44000,DestinationPort:443}}
func TestNATCleanupSelectsOnlyChangedManagedDecisions(t *testing.T){
 old:=natCleanupFixture();f:=natFlow("100.100.100.7","170.114.78.80","95.214.212.100")
 check:=func(label string,next Config,flow natCleanupFlow,want,ambiguous bool){t.Helper();got,amb:=natCleanupNeeded(compileNATCleanup(old),compileNATCleanup(next),flow);if got!=want||amb!=ambiguous{t.Fatalf("%s: reset=%v ambiguous=%v",label,got,amb)}}
 next:=natCleanupFixture();next.SourceNATRules[0].PublicIP="91.240.83.187"
 check("old mapping",next,f,true,false)
 check("already new",next,natFlow("100.100.100.7","170.114.78.80","91.240.83.187"),false,false)
 check("other client",next,natFlow("192.0.2.2","170.114.78.80","95.214.212.100"),false,false)
 check("unmanaged NAT",next,natFlow("100.100.100.7","170.114.78.80","203.0.113.1"),false,false)
 check("unchanged",old,f,false,false)
 next.SourceNATRules[0].Name="renamed";next.SourceNATRules[0].PublicIP=old.SourceNATRules[0].PublicIP
 check("rename",next,f,false,false)
 next.SourceNATRules[0].Disabled=true;check("disabled",next,f,true,false)
 next=natCleanupFixture();next.SourceNATRules[0].Egress=[]string{"wan1"};next.SourceNATRules[0].RoutingVRF="new-provider";check("provider only",next,f,true,false)
 check("removed",Config{},f,true,false)
 check("no prior ownership",next,natFlow("100.100.100.7","170.114.78.80","100.100.100.7"),false,false)
}
func TestNATCleanupMatchingListsPortsOrderAndExclusions(t *testing.T){
 old:=natCleanupFixture();base:=old.SourceNATRules[0];specific:=base;specific.Name="specific";specific.PublicIP="91.240.83.187";specific.Destinations=[]string{"170.114.0.0/16"};specific.Protocol="tcp,udp";specific.DestinationPorts="443,8000-8100"
 next:=natCleanupFixture();next.SourceNATRules=append([]SourceNATRule{specific},next.SourceNATRules...)
 f:=natFlow("100.100.100.7","170.114.78.80","95.214.212.100")
 check:=func(label string,c Config,flow natCleanupFlow,want bool){t.Helper();got,amb:=natCleanupNeeded(compileNATCleanup(old),compileNATCleanup(c),flow);if got!=want||amb{t.Fatalf("%s reset=%v ambiguous=%v",label,got,amb)}}
 check("promoted specific",next,f,true);f.DestinationPort=80;check("other port",next,f,false);f.DestinationPort=443;f.Protocol=1;check("other protocol",next,f,false);f.Protocol=17;check("UDP",next,f,true)
 next.SourceNATRules[0].SourceExcludedSubnets=[]string{"100.100.100.0/24"};check("source exclusion",next,f,false)
 next.SourceNATRules[0].SourceExcludedSubnets=nil;next.SourceNATRules[0].DestinationExcludedSubnets=[]string{"170.114.78.80/32"};check("destination exclusion",next,f,false)
 next.SourceNATRules[0].DestinationExcludedSubnets=nil;next.SourceNATRules[0].DestinationAddressLists=[]string{"CDN"};next.SourceNATRules[0].DestinationStaticSubnets=nil;next.AddressLists=[]AddressList{{Name:"CDN",Subnets:[]string{"198.51.100.0/24"}}};check("address list removes match",next,f,false)
 next.AddressLists[0].Subnets=[]string{"170.114.0.0/16"};check("address list adds match",next,f,true)
 next.SourceNATRules=[]SourceNATRule{base,specific};check("fallback remains first",next,f,false)
 next.SourceNATRules=[]SourceNATRule{specific,base};next.Interfaces=[]InterfaceState{{Name:"wan0",Disabled:true}};check("disabled egress",next,f,true)
}
func TestNATCleanupSkipsAmbiguousIngress(t *testing.T){
 old:=natCleanupFixture();second:=old.SourceNATRules[0];second.Ingress="lan1";old.SourceNATRules=append(old.SourceNATRules,second)
 next:=natCleanupFixture();next.SourceNATRules[0].PublicIP="91.240.83.187";next.SourceNATRules=append(next.SourceNATRules,second)
 reset,amb:=natCleanupNeeded(compileNATCleanup(old),compileNATCleanup(next),natFlow("100.100.100.7","170.114.78.80","95.214.212.100"));if reset||!amb{t.Fatal(reset,amb)}
}
func TestNATCleanupMalformedAttributesAndMissingIdentity(t *testing.T){
 for _,raw:=range [][]byte{{1},{3,0,1,0},{9,0,1,0},{4,0,1,0,4,0,1,0}} {if _,err:=natAttrs(raw);err==nil{t.Fatal("accepted malformed attributes",raw)}}
 raw:=append([]byte{2,0,0,0},natAttr(3,[]byte{0,0,0,16})...);if _,eligible,err:=decodeNATConntrack(raw);err!=nil||eligible{t.Fatal(eligible,err)}
 s:=natConntrackSocket{};if _,err:=s.remove(natCleanupFlow{});err==nil{t.Fatal("delete without identity")}
}
func TestNATCleanupRunsOnlyAfterConfirmedCommit(t *testing.T){
 old,next:=natCleanupFixture(),natCleanupFixture();next.SourceNATRules[0].PublicIP="91.240.83.187"
 calls:=0;e:=&Engine{Dir:t.TempDir(),Current:old,Pending:&Journal{Previous:old,Proposed:next,Deadline:time.Now().Add(time.Minute)},NATCleanup:func(context.Context,Config,Config)(NATCleanupReport,error){calls++;return NATCleanupReport{Reset:3},errors.New("test cleanup failure")}}
 if err:=e.save("pending.json",e.Pending);err!=nil{t.Fatal(err)}
 s:=&Server{Engine:e};w:=httptest.NewRecorder();s.api(w,httptest.NewRequest("POST","/api/confirm",nil))
 if w.Code!=200||calls!=1||e.Pending!=nil||e.Current.SourceNATRules[0].PublicIP!=next.SourceNATRules[0].PublicIP||e.LastNATCleanup.Error==""{t.Fatal(w.Code,w.Body.String(),calls,e.LastNATCleanup)}
 e.cleanupSourceNATLocked(next,next);if calls!=1{t.Fatal("cleanup for unchanged config")}
 // A missing journal prevents commitment and cleanup.
 e.Pending=&Journal{Previous:next,Proposed:old,Deadline:time.Now().Add(time.Minute)}
 if err:=os.Remove(filepath.Join(e.Dir,"pending.json"));!os.IsNotExist(err){t.Fatal(err)}
 w=httptest.NewRecorder();s.api(w,httptest.NewRequest("POST","/api/confirm",nil));if w.Code!=500||calls!=1{t.Fatal("cleanup before failed commit",w.Code,calls)}
}

// Explicit read-only production verification. It never invokes remove or the
// cleanup callback, and only prints aggregate counts, not client tuples.
func TestReviewNATCleanupReadOnly(t *testing.T){
 if os.Getenv("NATDECK_REVIEW_NAT_CLEANUP")!="1"{t.Skip("explicit read-only production review required")}
 raw,err:=os.ReadFile("/var/lib/natdeck/config.json");if err!=nil{t.Fatal(err)};var old,next Config
 if err=json.Unmarshal(raw,&old);err!=nil{t.Fatal(err)};if err=json.Unmarshal(raw,&next);err!=nil{t.Fatal(err)}
 if len(next.SourceNATRules)<2{t.Fatal("expected saved source NAT rules")};next.SourceNATRules[1].PublicIP="203.0.113.254"
 start:=time.Now();ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel();sock,err:=openNATConntrack(ctx);if err!=nil{t.Fatal(err)};defer sock.close()
 flows,err:=sock.dump();if err!=nil{t.Fatal(err)};a,b:=compileNATCleanup(old),compileNATCleanup(next);selected,ambiguous:=0,0
 for _,f:=range flows{if ctx.Err()!=nil{t.Fatal(ctx.Err())};reset,amb:=natCleanupNeeded(a,b,f);if reset{selected++};if amb{ambiguous++}}
 fmt.Printf("READ-ONLY: NAT bindings=%d hypothetical affected=%d ambiguous=%d elapsed=%s; no deletions\n",len(flows),selected,ambiguous,time.Since(start))
}

package main

import(
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "sync/atomic"
 "testing"
 "time"
)

func TestASNScheduleTimezonesAndDST(t *testing.T){
 for _,c:=range []ASNSchedule{{Time:"24:00",Timezone:"UTC"},{Time:"3:00",Timezone:"UTC"},{Time:"03:00",Timezone:"bad/zone"},{Time:"03:00"}}{if validateASNSchedule(c)==nil{t.Fatal("invalid schedule accepted",c)}}
 loc,_:=time.LoadLocation("America/New_York");c:=ASNSchedule{Enabled:true,Time:"02:30",Timezone:loc.String()}
 next:=nextASNRun(time.Date(2026,3,7,12,0,0,0,loc),c).In(loc);if next.Day()!=8||next.Hour()!=3||next.Minute()!=0{t.Fatal("skipped DST time",next)}
 c.Time="01:30";next=nextASNRun(time.Date(2026,10,31,12,0,0,0,loc),c).In(loc);_,offset:=next.Zone();if next.Day()!=1||next.Hour()!=1||offset!=-4*3600{t.Fatal("first DST occurrence",next)}
 following:=nextASNRun(next.Add(time.Minute),c).In(loc);if following.Day()!=2{t.Fatal("repeated hour ran twice",following)}
 c=ASNSchedule{Enabled:true,Time:"03:00",Timezone:"Asia/Beirut"};now:=time.Date(2026,11,20,12,0,0,0,time.UTC);next=nextASNRun(now,c);beirut,_:=time.LoadLocation(c.Timezone);if next.In(beirut).Hour()!=3||!next.After(now){t.Fatal(next)}
 c.Enabled=false;if !nextASNRun(now,c).IsZero(){t.Fatal("disabled schedule has a next run")}
}
func waitASNScheduler(t *testing.T,m *asnScheduler){t.Helper();deadline:=time.Now().Add(time.Second);for time.Now().Before(deadline){m.mu.Lock();running:=m.data.State.Running;m.mu.Unlock();if !running{return};time.Sleep(time.Millisecond)};t.Fatal("scheduler did not finish")}
func TestASNSchedulerSaveRunAndRestore(t *testing.T){
 s:=&Server{Engine:&Engine{Dir:t.TempDir()}};m:=newASNScheduler(s);s.ASNScheduler=m;defer m.close();var calls atomic.Int32
 m.mu.Lock();m.run=func(context.Context)(ASNRefreshResult,error){calls.Add(1);return ASNRefreshResult{Message:"ok"},nil};m.mu.Unlock()
 c:=ASNSchedule{Enabled:true,Time:"03:00",Timezone:"Asia/Beirut"};if err:=m.save(c,"stale");err==nil{t.Fatal("stale schedule edit accepted")}
 if err:=m.save(c,asnScheduleRevision(m.data.Config));err!=nil{t.Fatal(err)}
 m.mu.Lock();due:=m.data.State.NextRun;m.mu.Unlock();m.tick(due);waitASNScheduler(t,m);m.tick(due);if calls.Load()!=1{t.Fatal("scheduled task duplicated",calls.Load())}
 m.mu.Lock();next:=m.data.State.NextRun;status:=m.data.State.Status;m.mu.Unlock();if !next.After(due)||status!="Success"{t.Fatal(next,status)}
 if err:=m.start(true,time.Now());err!=nil{t.Fatal(err)};waitASNScheduler(t,m);if calls.Load()!=2{t.Fatal("manual task did not run")}
 m.close();saved:=newASNScheduler(s);defer saved.close();saved.mu.Lock();restored:=saved.data.Config;saved.mu.Unlock();if !same(restored,c){t.Fatal("schedule not restored",restored)}
}
func TestASNSchedulerDeferralAndCancellation(t *testing.T){
 s:=&Server{Engine:&Engine{Dir:t.TempDir()}};m:=newASNScheduler(s);defer m.close()
 m.mu.Lock();m.run=func(context.Context)(ASNRefreshResult,error){return ASNRefreshResult{},errASNRefreshDeferred};m.mu.Unlock()
 c:=m.data.Config;c.Enabled=true;if err:=m.save(c,asnScheduleRevision(m.data.Config));err!=nil{t.Fatal(err)}
 if err:=m.start(true,time.Now());err!=nil{t.Fatal(err)};waitASNScheduler(t,m)
 m.mu.Lock();state:=m.data.State;m.run=func(ctx context.Context)(ASNRefreshResult,error){<-ctx.Done();return ASNRefreshResult{},ctx.Err()};m.mu.Unlock();if state.Status!="Deferred"||time.Until(state.NextRun)>6*time.Minute{t.Fatal(state)}
 if err:=m.start(true,time.Now());err!=nil{t.Fatal(err)}
 c.Enabled=false;if err:=m.save(c,asnScheduleRevision(m.data.Config));err!=nil{t.Fatal(err)};waitASNScheduler(t,m)
 m.mu.Lock();state=m.data.State;m.mu.Unlock();if state.Status!="Cancelled"||!state.NextRun.IsZero(){t.Fatal(state)}
}
func TestASNRefreshFailureAndConcurrentEdit(t *testing.T){
 c:=combinedNATFixture();c.SourceNATRules[0].ASNMatch=ASNMatch{DestinationASNs:[]uint32{32934},DestinationASNResolvedAt:time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}
 e:=&Engine{Dir:t.TempDir(),Current:c};if err:=e.save("config.json",c);err!=nil{t.Fatal(err)}
 s:=&Server{Engine:e,ASNFetch:func(context.Context,uint32)(ASNPrefixResult,error){return ASNPrefixResult{},errors.New("provider unavailable")}}
 if _,err:=s.refreshSavedASNs(context.Background());err==nil||!same(e.Current,c){t.Fatal("lookup failure changed rules",err)}
 e.Pending=&Journal{};if _,err:=s.refreshSavedASNs(context.Background());!errors.Is(err,errASNRefreshDeferred){t.Fatal(err)};e.Pending=nil
 s.ASNFetch=func(context.Context,uint32)(ASNPrefixResult,error){e.mu.Lock();e.Current.SourceNATRules[0].PublicIP="95.214.213.101";e.save("config.json",e.Current);e.mu.Unlock();return ASNPrefixResult{ASN:32934,Prefixes:[]string{"31.13.64.0/18"},FetchedAt:time.Now().UTC()},nil}
 if _,err:=s.refreshSavedASNs(context.Background());!errors.Is(err,errASNRefreshDeferred)||e.Current.SourceNATRules[0].PublicIP!="95.214.213.101"{t.Fatal("concurrent edit was overwritten",err)}
}
func TestASNRefreshPlanScope(t *testing.T){
 c:=combinedNATFixture();p:=Plan{Steps:[]Step{{Description:"Protect forwarding before network changes"},{Description:"Replace destination-subnet policy rules"}}}
 got,err:=asnRefreshPlan(p,c,c);if err!=nil||len(got.Steps)!=1{t.Fatal(got,err)}
 p.Steps=append(p.Steps,Step{Description:"Reload FRR"});if _,err=asnRefreshPlan(p,c,c);err==nil{t.Fatal("unrelated changes accepted")}
}
func TestKernelASNScheduledRefreshAndRollback(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=combinedNATFixture();c.Addresses=[]Address{{Interface:"lan0",CIDR:"10.10.0.1/30"},{Interface:"eth0.2746",CIDR:"10.190.227.130/30"}}
 c.Routes=append(c.Routes,Route{Destination:"95.214.213.0/24",Gateway:"10.10.0.2",Interface:"lan0",Metric:100})
 c.VRFClients=[]VRFClientPolicy{{Name:"Prepared provider path",VRF:"vrf-farahnet",Ingress:"lan0",Gateway:"10.10.0.2",Sources:[]string{"95.214.213.0/24"},Priority:11010,DefaultGateway:"10.190.227.129",DefaultInterface:"eth0.2746"}}
 c.QUICLearning=&QUICLearning{Interfaces:[]string{"lan0"},TTLSeconds:3600}
 c.FirewallRules=[]FirewallRule{{Name:"Selective QUIC",Protocol:"udp",DestinationPort:443,TCPObservedOnly:true}}
 c.SourceNATRules[0].ASNMatch=ASNMatch{DestinationASNs:[]uint32{32934},DestinationASNResolvedAt:time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}
 c.SourceNATRules[0].DestinationStaticSubnets=[]string{"203.0.113.0/24"};c.SourceNATRules[0].Destinations=append(c.SourceNATRules[0].Destinations,"203.0.113.0/24")
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:"add element inet natdeck_guard quic_learned { 100.100.60.1 . 1.1.1.1 timeout 600s }\n"})
 cleanupCalls:=0;e.NATCleanup=func(context.Context,Config,Config)(NATCleanupReport,error){cleanupCalls++;return NATCleanupReport{},nil};selected:="31.13.64.0/18";failSync:=false
 s:=&Server{Engine:e,ASNFetch:func(context.Context,uint32)(ASNPrefixResult,error){return ASNPrefixResult{ASN:32934,Prefixes:[]string{selected},FetchedAt:time.Now().UTC()},nil},AuxiliaryConfigReview:func(ctx context.Context,c Config,review bool)error{if !review&&failSync{failSync=false;return errors.New("simulated helper failure")};return nil}}
 checkLearning:=func(){t.Helper();if out:=mustRun(t,cmd("nft","list","table","ip",sourceNATTable));!strings.Contains(out,"203.0.113.0/24"){t.Fatal("static destination lost",out)};if out:=mustRun(t,cmd("nft","list","set","inet","natdeck_guard","quic_learned"));!strings.Contains(out,"100.100.60.1"){t.Fatal("firewall learning was cleared",out)}}
 result,err:=s.refreshSavedASNs(context.Background());if err!=nil||result.ChangedRules!=1{t.Fatal(result,err)};checkLearning()
 if e.Pending!=nil||e.Current.SourceNATRules[0].Destinations[0]!=selected{t.Fatal("refresh not committed")}
 var saved Config;raw,_:=os.ReadFile(filepath.Join(e.Dir,"config.json"));json.Unmarshal(raw,&saved);if saved.SourceNATRules[0].Destinations[0]!=selected{t.Fatal("snapshot not saved")}
 selected="8.8.8.0/24";failSync=true
 if _,err:=s.refreshSavedASNs(context.Background());err==nil{t.Fatal("helper failure accepted")};checkLearning()
 if e.Pending!=nil||e.Current.SourceNATRules[0].Destinations[0]!="31.13.64.0/18"{t.Fatal("failed update did not roll back")}
 if out:=mustRun(t,cmd("nft","list","table","ip",sourceNATTable));!strings.Contains(out,"31.13.64.0/18")||strings.Contains(out,"8.8.8.0/24"){t.Fatal("NAT rollback failed",out)}
 e.Run=func(command Command)(string,error){if command.Input!=""&&strings.Contains(command.Input,"snat to")&&strings.Contains(command.Input,"8.8.8.0/24"){return "",errors.New("simulated nft failure")};return execute(command)}
 if _,err:=s.refreshSavedASNs(context.Background());err==nil{t.Fatal("nft failure accepted")};checkLearning();e.Run=execute
 if e.Pending!=nil||e.Current.SourceNATRules[0].Destinations[0]!="31.13.64.0/18"{t.Fatal("native update rollback failed")}
 selected="31.13.64.0/18";before:=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable));result,err=s.refreshSavedASNs(context.Background());if err!=nil||result.ChangedRules!=0{t.Fatal(result,err)}
 if cleanupCalls!=1{t.Fatal("cleanup must run once after successful changed ASN commit only",cleanupCalls)}
 if after:=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable));before!=after{t.Fatal("unchanged ASN lists reloaded NAT")};checkLearning()
}

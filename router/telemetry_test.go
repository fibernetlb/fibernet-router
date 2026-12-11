package main
import("fmt";"testing";"time";"path/filepath";"math";"os";"context";"net/http/httptest";"net/http";"strings")
func trafficSample(at time.Time,rx,tx uint64,index int)Metrics{return Metrics{At:at,Interfaces:[]InterfaceMetric{{Name:"eth0.10",Index:index,RxBytes:rx,TxBytes:tx}}}}
func TestTrafficWeightedBucketsAndRestart(t *testing.T){
 path:=filepath.Join(t.TempDir(),"traffic-history.json");h:=newTrafficHistory(path,false);base:=time.Unix(1767225895,0) // 5 seconds before a 5-minute boundary.
 base=time.Unix(base.Unix()/300*300+295,0)
 h.record(trafficSample(base,0,0,10));h.record(trafficSample(base.Add(10*time.Second),10000000,5000000,10));h.record(trafficSample(base.Add(20*time.Second),30000000,15000000,10))
 rows:=h.Data.Interfaces["eth0.10"].Periods["daily"];if len(rows)!=2||rows[0].Seconds!=5||rows[1].Seconds!=15 {t.Fatalf("bucket boundary %+v",rows)}
 if math.Abs(rows[0].RxBits/rows[0].Seconds-8e6)>1 {t.Fatal(rows)}
 view:=h.view("eth0.10",base.Add(20*time.Second)).(map[string]any);g:=view["graphs"].([]trafficGraph)[0]
 if math.Abs(g.AvgIn-12e6)>1||math.Abs(g.AvgOut-6e6)>1 {t.Fatalf("weighted average %+v",g)}
 h.flush();restored:=newTrafficHistory(path,false);if restored.StorageError!=""||len(restored.Data.Interfaces["eth0.10"].Periods["daily"])!=2 {t.Fatal("history not restored",restored.StorageError)}
 restored.record(trafficSample(base.Add(time.Hour),10000000000,5000000000,10))
 if got:=restored.Data.Interfaces["eth0.10"].Periods["daily"];len(got)!=2 {t.Fatal("restart bridged an unobserved gap",got)}
 if info,err:=os.Stat(path);err!=nil||info.Mode().Perm()!=0600 {t.Fatal("history file permissions",err)}
}
func TestTrafficResetsGapsAndAutomaticDiscovery(t *testing.T){
 h:=newTrafficHistory(filepath.Join(t.TempDir(),"history.json"),true);at:=time.Unix(1767225899,0) // Deliberately cross a bucket boundary.
 h.record(trafficSample(at,100,100,1));h.record(trafficSample(at.Add(2*time.Second),200,300,1))
 before:=0.0;for _,b:=range h.Data.Interfaces["eth0.10"].Periods["daily"]{before+=b.Seconds}
 h.record(trafficSample(at.Add(4*time.Second),1,1,1))
 h.record(trafficSample(at.Add(6*time.Second),10000,10000,2))
 h.record(trafficSample(at.Add(time.Hour),100000,100000,2))
 total:=0.0;for _,b:=range h.Data.Interfaces["eth0.10"].Periods["daily"]{total+=b.Seconds}
 if total!=before {t.Fatal("reset, replacement or gap produced invented samples",total)}
 m:=trafficSample(at.Add(time.Hour+2*time.Second),100100,100100,2);m.Interfaces=append(m.Interfaces,InterfaceMetric{Name:"eth1",Index:33,RxBytes:0,TxBytes:0},InterfaceMetric{Name:"lo",Index:1})
 h.record(m);if h.Data.Interfaces["eth1"]==nil||h.Data.Interfaces["lo"]==nil {t.Fatal("new Ethernet or loopback not discovered")}
}
func TestTrafficRetentionAndCorruptPreservation(t *testing.T){
 path:=filepath.Join(t.TempDir(),"history.json");h:=newTrafficHistory(path,true);base:=time.Unix(1700000000,0)
 for day:=0;day<400;day++{at:=base.Add(time.Duration(day)*24*time.Hour);h.record(trafficSample(at,uint64(day*1000),0,1));h.record(trafficSample(at.Add(2*time.Second),uint64(day*1000+100),0,1))}
 if err:=validateTrafficDisk(h.Data);err!=nil{t.Fatal(err)}
 for _,p:=range trafficPeriods {if len(h.Data.Interfaces["eth0.10"].Periods[p.Key])>int(p.Window/p.Step)+2 {t.Fatal("unbounded storage")}}
 if err:=os.WriteFile(path,[]byte("broken"),0600);err!=nil{t.Fatal(err)}
 corrupt:=newTrafficHistory(path,false);corrupt.record(trafficSample(time.Now(),0,0,1));corrupt.flush();b,_:=os.ReadFile(path)
 if corrupt.StorageError==""||string(b)!="broken" {t.Fatal("corrupt history overwritten")}
}
func TestHistoryAndNetwatchRequireAuthentication(t *testing.T){
 s:=&Server{session:"expected",PublicHosts:map[string]bool{},TrafficHistory:newTrafficHistory(filepath.Join(t.TempDir(),"history.json"),true),Netwatch:newNetwatchManager(filepath.Join(t.TempDir(),"netwatch.json"),true)};defer s.Netwatch.close()
 for _,path:=range []string{"/api/traffic-history","/api/tools/netwatch"}{r:=httptest.NewRequest("GET","http://localhost"+path,nil);w:=httptest.NewRecorder();s.handler(w,r);if w.Code!=401 {t.Fatal("unauthenticated endpoint",path,w.Code)}}
 r:=httptest.NewRequest("GET","http://localhost/api/traffic-history?interface=../etc",nil);r.AddCookie(&http.Cookie{Name:"natdeck_session",Value:"expected"});w:=httptest.NewRecorder();s.handler(w,r);if w.Code!=400 {t.Fatal(w.Code,w.Body.String())}
}
func netwatchFixture()netwatchConfig{return netwatchConfig{ID:"test",Name:"Test",Target:"127.0.0.1",Interval:5,Timeout:1,Failures:2,Recoveries:2,ScriptTimeout:1,RunInitial:true}}
func TestNetwatchTransitionThresholds(t *testing.T){
 c:=netwatchFixture();tracker:=netwatchTracker{}
 events:=[]string{}
 for _,up:=range []bool{true,true,true,false,true,false,false,false,true,true,true}{state,_,_:=tracker.observe(up,c);if state!=""{events=append(events,state)}}
 if strings.Join(events,",")!="up,down,up" {t.Fatal(events)}
 c.RunInitial=false;tracker=netwatchTracker{};tracker.observe(false,c);state,initial,changed:=tracker.observe(false,c);if state!=""||!initial||!changed||tracker.State!="down" {t.Fatal("initial execution suppression failed")}
}
func TestNetwatchValidationAndScripts(t *testing.T){
 c:=netwatchFixture();if err:=validateNetwatch([]netwatchConfig{c});err!=nil {t.Fatal(err)}
 for _,target:=range []string{"-c 100","1.1.1.1;reboot","bad\nname"}{bad:=c;bad.Target=target;if validateNetwatch([]netwatchConfig{bad})==nil {t.Fatal("invalid ping target accepted",target)}}
 c.UpScript=`printf '%s|%s' "$NETWATCH_STATE" "$NETWATCH_TARGET"`
 code,out:=runNetwatchScript(context.Background(),c,"up");if code!=0||out!="up|127.0.0.1" {t.Fatal(code,out)}
 c.DownScript="exit 7";code,_=runNetwatchScript(context.Background(),c,"down");if code!=7 {t.Fatal(code)}
 c.UpScript="sleep 30 & wait";ctx,cancel:=context.WithTimeout(context.Background(),100*time.Millisecond);defer cancel();start:=time.Now();code,_=runNetwatchScript(ctx,c,"up");if code!=124||time.Since(start)>2*time.Second {t.Fatal("script process-group timeout failed",code,time.Since(start))}
}
func TestNetwatchPersistenceDisabledAndPreview(t *testing.T){
 path:=filepath.Join(t.TempDir(),"netwatch.json");m:=newNetwatchManager(path,false);c:=netwatchFixture();c.Disabled=true;c.UpScript="printf saved"
 if err:=m.replace([]netwatchConfig{c});err!=nil {t.Fatal(err)};m.close()
 restored:=newNetwatchManager(path,false);defer restored.close();if len(restored.Configs)!=1||restored.Configs[0].UpScript!=c.UpScript||restored.Workers[c.ID].Status.State!="disabled" {t.Fatal("disabled monitor settings lost")}
 preview:=newNetwatchManager(path,true);defer preview.close();if len(preview.Workers)!=0||preview.replace([]netwatchConfig{c})==nil {t.Fatal("preview can run or save monitors")}
}
func TestNetwatchInitialAndTransitionScriptsOnce(t *testing.T){
 m:=newNetwatchManager(filepath.Join(t.TempDir(),"netwatch.json"),true);defer m.close();c:=netwatchFixture();c.Failures=1;c.Recoveries=1
 w:=&netwatchWorker{Config:c,Cancel:func(){},Status:netwatchStatus{State:"unknown",Events:[]netwatchEvent{}}};m.Workers[c.ID]=w
 var calls []string;up:=true
 m.probe=func(context.Context,netwatchConfig)(bool,float64,string){return up,1,""}
 m.script=func(_ context.Context,_ netwatchConfig,state string)(int,string){calls=append(calls,state);return 0,"ok"}
 for _,result:=range []bool{true,true,false,false,true,true}{up=result;m.tick(context.Background(),w)}
 if strings.Join(calls,",")!="up,down,up"||len(w.Status.Events)!=3||!w.Status.Events[2].Initial {t.Fatal(calls,w.Status.Events)}
}
func BenchmarkTrafficHistoryRecord(b *testing.B){
 h:=newTrafficHistory(filepath.Join(b.TempDir(),"history.json"),true);at:=time.Now();m:=Metrics{At:at}
 for i:=0;i<32;i++ {m.Interfaces=append(m.Interfaces,InterfaceMetric{Name:fmt.Sprintf("eth0.%d",i+1),Index:i+1})}
 h.record(m);b.ResetTimer()
 for i:=0;i<b.N;i++ {m.At=m.At.Add(2*time.Second);for j:=range m.Interfaces {m.Interfaces[j].RxBytes+=250000000;m.Interfaces[j].TxBytes+=125000000};h.record(m)}
}
func TestKernelNetwatchRealProbeAndInitialScripts(t *testing.T){
 _=kernelEngine(t)
 manager:=newNetwatchManager(filepath.Join(t.TempDir(),"netwatch.json"),false);defer manager.close()
 up:=netwatchFixture();up.ID="loopback";up.Name="Loopback test";up.Interface="lo";up.Failures=1;up.Recoveries=1;up.UpScript="printf initial-up"
 down:=up;down.ID="unreachable";down.Name="Unreachable test";down.Target="192.0.2.1";down.Interface="";down.DownScript="printf initial-down"
 if err:=manager.replace([]netwatchConfig{up,down});err!=nil {t.Fatal(err)}
 deadline:=time.Now().Add(4*time.Second)
 for time.Now().Before(deadline){
  manager.mu.Lock();u:=manager.Workers[up.ID].Status;d:=manager.Workers[down.ID].Status;manager.mu.Unlock()
  if len(u.Events)>0&&len(d.Events)>0 {
   if u.State!="up"||d.State!="down"||u.Events[0].Output!="initial-up"||d.Events[0].Output!="initial-down" {t.Fatal(u,d)}
   return
  };time.Sleep(20*time.Millisecond)
 };t.Fatal("initial probe scripts did not complete")
}

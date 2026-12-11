package main
import("testing";"time";"net/http";"net/http/httptest";"strings";"path/filepath")
func TestDashboardMonitoringActivity(t *testing.T){
 s:=&Server{session:"allowed",Engine:&Engine{Dir:t.TempDir()}};if s.dashboardMonitoringActive(time.Now()){t.Fatal("monitoring starts without a browser")}
 request:=func(cookie bool){r:=httptest.NewRequest("GET","http://localhost:9080/api/status",nil);if cookie{r.AddCookie(&http.Cookie{Name:"natdeck_session",Value:"allowed"})};w:=httptest.NewRecorder();s.handler(w,r);if cookie&&w.Code!=200||!cookie&&w.Code!=401{t.Fatal(w.Code)}}
 request(false);if s.dashboardMonitoringActive(time.Now()){t.Fatal("unauthenticated request woke monitoring")}
 request(true);seen:=s.dashboardSeenAt;if !s.dashboardMonitoringActive(seen.Add(14*time.Second))||s.dashboardMonitoringActive(seen.Add(15*time.Second)){t.Fatal("idle timeout incorrect")}
 s.dashboardSeenAt=time.Now().Add(-time.Minute);request(true);if !s.dashboardMonitoringActive(time.Now()){t.Fatal("reopening did not resume monitoring")}
}
func TestHistoryInterfaceCountersAndIdentity(t *testing.T){
 text:="Inter-| Receive | Transmit\n lo: 100 1 0 0 0 0 0 0 200 1 0 0 0 0 0 0\n vlan10: 300 1 0 0 0 0 0 0 400 1 0 0 0 0 0 0\n gone: 1 0 0 0 0 0 0 0 2 0 0 0 0 0 0 0\n bad: invalid\n ../../bad: 1 0 0 0 0 0 0 0 2 0 0 0 0 0 0 0"
 index:=map[string]int{"lo":1,"vlan10":22};rows:=historyInterfaces(text,func(name string)int{return index[name]})
 if len(rows)!=2||rows[0].RxBytes!=100||rows[0].TxBytes!=200||rows[1].Index!=22{t.Fatal(rows)}
 index["vlan10"]=33;if historyInterfaces(text,func(name string)int{return index[name]})[1].Index!=33{t.Fatal("recreated interface retained old identity")}
 if len(historyInterfaces(strings.ReplaceAll(text,"100","invalid"),func(name string)int{return index[name]}))!=1{t.Fatal("bad counter accepted")}
}
func TestIdleMonitoringSkipsWorkAndKeepsHistory(t *testing.T){
 commands,scans:=0,0;s:=&Server{Engine:&Engine{Dir:t.TempDir(),Run:func(c Command)(string,error){commands++;return "[]",nil}},TrafficHistory:newTrafficHistory(filepath.Join(t.TempDir(),"traffic.json"),true)}
 s.Engine.Current.BGP.Enabled=true;oldAt:=time.Now().Add(-time.Minute);s.Metrics.At=oldAt
 metrics,cc:=s.sampleMonitorCycle(false,Metrics{},CPU{},nil,true)
 if commands!=0||cc.Total!=0||!s.Metrics.At.Equal(oldAt){t.Fatal("idle monitoring executed dashboard work")}
 if len(metrics.Interfaces)==0||s.TrafficHistory.Data.Interfaces["lo"]==nil{t.Fatal("idle traffic history stopped")}
 resources:=newResourceSampler();resources.scanProcesses=func()map[int]processReading{scans++;return map[int]processReading{}}
 active,_:=s.sampleMonitorCycle(true,metrics,CPU{},resources,true)
 if commands!=5||scans!=1||!s.Metrics.At.Equal(active.At)||len(s.Snapshot)!=4{t.Fatal("dashboard did not resume",commands,scans)}
 commands=0;s.sampleMonitorCycle(false,active,CPU{},nil,true);if commands!=0||scans!=1{t.Fatal("closed dashboard still collected processes or BGP status")}
}

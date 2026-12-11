package main

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "os"
 "path/filepath"
 "regexp"
 "sync"
 "time"
 _ "time/tzdata"
)

type ASNSchedule struct{Enabled bool `json:"enabled"`;Time string `json:"time"`;Timezone string `json:"timezone"`}
type ASNScheduleEvent struct{At time.Time `json:"at"`;Status string `json:"status"`;Message string `json:"message"`;Result ASNRefreshResult `json:"result"`}
type ASNScheduleState struct{NextRun time.Time `json:"nextRun"`;LastRun time.Time `json:"lastRun"`;LastSuccess time.Time `json:"lastSuccess"`;Running bool `json:"running"`;Status string `json:"status"`;Error string `json:"error"`;Result ASNRefreshResult `json:"result"`;History []ASNScheduleEvent `json:"history"`}
type ASNScheduleDisk struct{Config ASNSchedule `json:"config"`;State ASNScheduleState `json:"state"`}
type asnScheduler struct{
 mu sync.Mutex;server *Server;path string;data ASNScheduleDisk;storageError string;closed bool
 ctx context.Context;cancel context.CancelFunc;jobCancel context.CancelFunc;wg sync.WaitGroup
 run func(context.Context)(ASNRefreshResult,error)
}
var scheduleClockPattern=regexp.MustCompile(`^(?:[01][0-9]|2[0-3]):[0-5][0-9]$`)
func validateASNSchedule(c ASNSchedule)error{
 if !scheduleClockPattern.MatchString(c.Time){return errors.New("choose a daily time in HH:MM format")}
 if len(c.Timezone)>64{return errors.New("timezone is too long")};if _,err:=time.LoadLocation(c.Timezone);err!=nil||c.Timezone==""{return errors.New("choose a valid IANA timezone, such as Asia/Beirut or UTC")};return nil
}
// Resolve wall-clock times in the chosen zone. On a skipped DST minute use
// the first available later minute; on a repeated hour select only its first
// occurrence. Calculate once when scheduling, not on each dashboard refresh.
func nextASNRun(now time.Time,c ASNSchedule)time.Time{
 if !c.Enabled{return time.Time{}}
 loc,err:=time.LoadLocation(c.Timezone);if err!=nil{return time.Time{}}
 var hour,minute int;if _,err=fmt.Sscanf(c.Time,"%d:%d",&hour,&minute);err!=nil{return time.Time{}}
 local:=now.In(loc);base:=time.Date(local.Year(),local.Month(),local.Day(),12,0,0,0,loc);wanted:=hour*60+minute
 for day:=0;day<7;day++{
  anchor:=base.AddDate(0,0,day);year,month,date:=anchor.Date();candidate:=time.Time{}
  for instant:=anchor.Add(-18*time.Hour);instant.Before(anchor.Add(18*time.Hour));instant=instant.Add(time.Minute){t:=instant.In(loc);y,m,d:=t.Date();if y==year&&m==month&&d==date&&t.Hour()*60+t.Minute()>=wanted{candidate=instant;break}}
  if candidate.After(now){return candidate.UTC()}
 }
 return time.Time{}
}
func asnScheduleRevision(c ASNSchedule)string{raw,_:=json.Marshal(c);sum:=sha256.Sum256(raw);return hex.EncodeToString(sum[:])}
func newASNScheduler(s *Server)*asnScheduler{
 ctx,cancel:=context.WithCancel(context.Background());m:=&asnScheduler{server:s,path:filepath.Join(s.Engine.Dir,"asn-scheduler.json"),ctx:ctx,cancel:cancel,run:s.refreshSavedASNs,data:ASNScheduleDisk{Config:ASNSchedule{Time:"03:00",Timezone:"Asia/Beirut"},State:ASNScheduleState{Status:"Never run",History:[]ASNScheduleEvent{}}}}
 if raw,err:=os.ReadFile(m.path);err==nil{var saved ASNScheduleDisk;if json.Unmarshal(raw,&saved)!=nil||validateASNSchedule(saved.Config)!=nil{m.storageError="Saved ASN schedule is invalid; automatic refresh is stopped"}else{m.data=saved;if len(m.data.State.History)>20{m.data.State.History=m.data.State.History[len(m.data.State.History)-20:]};if m.data.State.Running{m.data.State.Running=false;m.data.State.Status="Interrupted";m.data.State.Error="Previous refresh was interrupted; check the last result or run it again"};if m.data.Config.Enabled&&m.data.State.NextRun.IsZero(){m.data.State.NextRun=nextASNRun(time.Now(),m.data.Config)}}}else if !os.IsNotExist(err){m.storageError=err.Error()}
 if !s.Demo&&m.storageError==""{if err:=m.persistLocked();err!=nil{m.storageError=err.Error()}}
 if !s.Demo{m.wg.Add(1);go func(){defer m.wg.Done();m.tick(time.Now());ticker:=time.NewTicker(20*time.Second);defer ticker.Stop();for{select{case <-ctx.Done():return;case now:=<-ticker.C:m.tick(now)}}}()}
 return m
}
func(m *asnScheduler)persistLocked()error{
 if m.server.Demo{return errors.New("read-only preview cannot save schedules")}
 raw,err:=json.MarshalIndent(m.data,"","  ");if err!=nil{return err};tmp:=m.path+".tmp";if err=os.WriteFile(tmp,raw,0600);err!=nil{return err};return os.Rename(tmp,m.path)
}
func(m *asnScheduler)view()map[string]any{
 m.mu.Lock();defer m.mu.Unlock();raw,_:=json.Marshal(m.data);var copy ASNScheduleDisk;json.Unmarshal(raw,&copy)
 return map[string]any{"config":copy.Config,"state":copy.State,"revision":asnScheduleRevision(copy.Config),"readOnly":m.server.Demo,"storageError":m.storageError,"task":"ASN prefix refresh"}
}
func(m *asnScheduler)save(c ASNSchedule,revision string)error{
 if err:=validateASNSchedule(c);err!=nil{return err}
 m.mu.Lock();defer m.mu.Unlock();if m.server.Demo||m.closed{return errors.New("scheduler is read-only or stopped")};if revision!=asnScheduleRevision(m.data.Config){return errors.New("schedule changed; refresh before saving")}
 previous:=m.data;changed:=!same(c,m.data.Config);m.data.Config=c
 if changed{m.data.State.NextRun=nextASNRun(time.Now(),c)}
 if err:=m.persistLocked();err!=nil{m.data=previous;return err};m.storageError=""
 if changed&&m.jobCancel!=nil{m.jobCancel()};return nil
}
func(m *asnScheduler)tick(now time.Time){
 m.mu.Lock();due:=!m.closed&&m.storageError==""&&m.data.Config.Enabled&&!m.data.State.Running&&!m.data.State.NextRun.IsZero()&&!now.Before(m.data.State.NextRun);m.mu.Unlock();if due{_ = m.start(false,now)}
}
func(m *asnScheduler)start(manual bool,now time.Time)error{
 m.mu.Lock();defer m.mu.Unlock()
 if m.closed||m.server.Demo{return errors.New("read-only preview cannot run scheduled updates")};if m.storageError!=""{return errors.New(m.storageError)};if m.data.State.Running{return errors.New("ASN refresh is already running")}
 if !manual&&(!m.data.Config.Enabled||m.data.State.NextRun.IsZero()||now.Before(m.data.State.NextRun)){return nil}
 previous:=m.data;m.data.State.Running=true;m.data.State.LastRun=now.UTC();m.data.State.Status="Running";m.data.State.Error=""
 if !manual||(!m.data.State.NextRun.IsZero()&&!now.Before(m.data.State.NextRun)){m.data.State.NextRun=nextASNRun(now,m.data.Config)}
 if err:=m.persistLocked();err!=nil{m.data=previous;m.storageError=err.Error();return err}
 ctx,cancel:=context.WithTimeout(m.ctx,2*time.Minute);m.jobCancel=cancel;m.wg.Add(1)
 go func(){defer m.wg.Done();defer cancel();result,err:=m.run(ctx);finished:=time.Now().UTC();m.mu.Lock();defer m.mu.Unlock();m.jobCancel=nil;m.data.State.Running=false;m.data.State.Result=result
  status:="Success";message:=result.Message
  if err!=nil{status="Failed";message=err.Error();m.data.State.Error=message;if errors.Is(err,errASNRefreshDeferred){status="Deferred";if m.data.Config.Enabled{m.data.State.NextRun=finished.Add(5*time.Minute)}}else if errors.Is(err,context.Canceled){status="Cancelled"}}else{m.data.State.LastSuccess=finished;m.data.State.Error=""}
  m.data.State.Status=status;m.data.State.History=append(m.data.State.History,ASNScheduleEvent{At:finished,Status:status,Message:message,Result:result});if len(m.data.State.History)>20{m.data.State.History=m.data.State.History[len(m.data.State.History)-20:]}
  if err:=m.persistLocked();err!=nil{m.storageError=err.Error()}
 }();return nil
}
func(m *asnScheduler)close(){if m==nil{return};m.mu.Lock();m.closed=true;m.cancel();if m.jobCancel!=nil{m.jobCancel()};m.mu.Unlock();m.wg.Wait()}
func(s *Server) asnSchedulerAPI(w http.ResponseWriter,r *http.Request)bool{
 if r.URL.Path!="/api/scheduler/asn"&&r.URL.Path!="/api/scheduler/asn/run"{return false};m:=s.ASNScheduler;if m==nil{fail(w,503,errors.New("ASN scheduler unavailable"));return true}
 if r.Method=="GET"&&r.URL.Path=="/api/scheduler/asn"{reply(w,m.view());return true}
 if r.Method!="POST"{fail(w,405,errors.New("use GET or POST"));return true};if s.Demo{fail(w,403,errors.New("read-only preview cannot change schedules"));return true}
 if r.URL.Path=="/api/scheduler/asn/run"{if err:=m.start(true,time.Now());err!=nil{fail(w,409,err);return true};reply(w,m.view());return true}
 var body struct{Revision string `json:"revision"`;Config ASNSchedule `json:"config"`};if err:=decode(w,r,&body);err!=nil{fail(w,400,err);return true};if err:=m.save(body.Config,body.Revision);err!=nil{fail(w,400,err);return true};reply(w,m.view());return true
}

package main

import (
 "encoding/base64"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "os"
 "strings"
 "time"
)
const maintenanceWireLimit=24<<20
func maintenanceRestorePending()bool{_,err:=os.Stat("/var/lib/fibernet-router/restore-pending.json");return err==nil}
func maintenanceCall(socket string,request any)(json.RawMessage,error){
 conn,err:=net.DialTimeout("unix",socket,2*time.Second);if err!=nil{return nil,errors.New("Updates & Backup service is unavailable. Install or start fibernet-maintenance.service at the console.")};defer conn.Close();_ =conn.SetDeadline(time.Now().Add(15*time.Second))
 if err=json.NewEncoder(conn).Encode(request);err!=nil{return nil,errors.New("Maintenance request failed")}
 var response struct{Result json.RawMessage `json:"result"`;Error string `json:"error"`}
 if err=json.NewDecoder(io.LimitReader(conn,maintenanceWireLimit)).Decode(&response);err!=nil{return nil,errors.New("Maintenance response is invalid or too large")}
 if response.Error!=""{return nil,errors.New(response.Error)}
 if len(response.Result)==0{return nil,errors.New("Maintenance service returned no result")};return response.Result,nil
}
func(s *Server)maintenanceAPI(w http.ResponseWriter,r *http.Request)bool{
 if r.URL.Path!="/api/maintenance"&&r.URL.Path!="/api/maintenance/file"{return false}
 var request any
 if r.URL.Path=="/api/maintenance/file"{
  if r.Method!="GET"{fail(w,405,errors.New("use GET"));return true};request=map[string]string{"action":"file","id":r.URL.Query().Get("id")}
 }else if r.Method=="GET"{request=map[string]string{"action":"status"}
 }else if r.Method=="POST"{
  if s.Demo{fail(w,403,errors.New("read-only preview cannot run maintenance"));return true}
  var body struct{Action string `json:"action"`;RequestID string `json:"requestId"`;Confirmed bool `json:"confirmed"`;Tag string `json:"tag,omitempty"`;Passphrase string `json:"passphrase,omitempty"`;Data string `json:"data,omitempty"`;Stage string `json:"stage,omitempty"`;Mapping map[string]string `json:"mapping,omitempty"`}
  r.Body=http.MaxBytesReader(w,r.Body,maintenanceWireLimit);d:=json.NewDecoder(r.Body);d.DisallowUnknownFields()
  if err:=d.Decode(&body);err!=nil||d.Decode(new(any))!=io.EOF{fail(w,400,errors.New("invalid or oversized maintenance request"));return true}
  if !strings.Contains("|check|install|rollback|backup|stage|remap|apply|keep|discard|","|"+body.Action+"|")||len(body.RequestID)!=32{fail(w,400,errors.New("invalid maintenance action or request ID"));return true}
  if body.Action!="check"&&body.Action!="keep"&&body.Action!="discard"{s.Engine.mu.Lock();pending:=s.Engine.Pending!=nil;s.Engine.mu.Unlock();if pending{fail(w,409,errors.New("keep or roll back pending network changes first"));return true}}
  request=body
 }else{fail(w,405,errors.New("use GET or POST"));return true}
 result,err:=maintenanceCall("/run/fibernet-maintenance/control.sock",request);if err!=nil{fail(w,503,err);return true}
 if r.URL.Path=="/api/maintenance/file"{
  var file struct{Data string `json:"data"`};if json.Unmarshal(result,&file)!=nil{fail(w,503,errors.New("invalid encrypted backup response"));return true};raw,err:=base64.StdEncoding.DecodeString(file.Data);if err!=nil||len(raw)>16<<20||len(raw)<16||!strings.HasPrefix(string(raw[:16]),"FIBERNET-BACKUP"){fail(w,503,errors.New("invalid encrypted backup file"));return true}
  w.Header().Set("Content-Type","application/octet-stream");w.Header().Set("Content-Disposition","attachment; filename=\"fibernet-router.fnbak\"");_,_=w.Write(raw);return true
 }
 reply(w,result);return true
}

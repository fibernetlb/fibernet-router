package main

import (
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "os"
 "time"
)

// The dedicated local helper owns sysfs/proc writes. Dashboard filesystem
// restrictions remain unchanged; only root can connect to its Unix socket.
func(s *Server)tuningAPI(w http.ResponseWriter,r *http.Request)bool{
 if r.URL.Path!="/api/tuning" {return false}
 request:=map[string]any{"action":"status","interface":r.URL.Query().Get("interface")}
 switch r.Method {
 case "GET":
 case "POST":
  if s.Demo {fail(w,403,errors.New("read-only preview cannot apply tuning"));return true}
  var body struct{Action string `json:"action"`;Revision string `json:"revision"`;Profile json.RawMessage `json:"profile"`}
  if err:=decode(w,r,&body);err!=nil||(body.Action!="apply"&&body.Action!="restore")||len(body.Revision)!=64 {fail(w,400,errors.New("invalid tuning request"));return true}
  s.Engine.mu.Lock();defer s.Engine.mu.Unlock()
  if s.Engine.Pending!=nil {fail(w,409,errors.New("keep or roll back pending network changes first"));return true}
  request=map[string]any{"action":body.Action,"revision":body.Revision};if body.Action=="apply" {request["profile"]=body.Profile}
 default:fail(w,405,errors.New("use GET or POST"));return true
 }
 socket:="/run/natdeck-tuning/control.sock";if s.Demo&&os.Getenv("NATDECK_TUNING_PREVIEW_SOCKET")!="" {socket=os.Getenv("NATDECK_TUNING_PREVIEW_SOCKET")}
 conn,err:=net.DialTimeout("unix",socket,2*time.Second);if err!=nil {fail(w,503,errors.New("Tuning service is unavailable"));return true};defer conn.Close();_ = conn.SetDeadline(time.Now().Add(12*time.Second))
 if err=json.NewEncoder(conn).Encode(request);err!=nil {fail(w,503,errors.New("Tuning service request failed"));return true}
 var response struct{Result json.RawMessage `json:"result"`;Error string `json:"error"`}
 if err=json.NewDecoder(io.LimitReader(conn,1<<20)).Decode(&response);err!=nil {fail(w,503,errors.New("Tuning service response failed"));return true}
 if response.Error!="" {fail(w,400,errors.New(response.Error));return true};if len(response.Result)==0 {fail(w,503,errors.New("Tuning service returned no status"));return true};reply(w,response.Result);return true
}

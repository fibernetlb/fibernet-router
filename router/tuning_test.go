package main

import (
 "encoding/json"
 "net"
 "net/http/httptest"
 "path/filepath"
 "strings"
 "testing"
)
func TestTuningPreviewRejectsApply(t *testing.T){
 s:=&Server{Demo:true};w:=httptest.NewRecorder();s.tuningAPI(w,httptest.NewRequest("POST","/api/tuning",strings.NewReader(`{"action":"apply"}`)));if w.Code!=403 {t.Fatal(w.Code)}
}
func TestTuningStatusUsesLocalHelper(t *testing.T){
 socket:=filepath.Join(t.TempDir(),"tuning.sock");listener,err:=net.Listen("unix",socket);if err!=nil {t.Fatal(err)};defer listener.Close();t.Setenv("NATDECK_TUNING_PREVIEW_SOCKET",socket)
 received:=make(chan map[string]any,1)
 go func(){conn,e:=listener.Accept();if e!=nil {return};defer conn.Close();var request map[string]any;_ = json.NewDecoder(conn).Decode(&request);received<-request;_ = json.NewEncoder(conn).Encode(map[string]any{"result":map[string]any{"installed":true,"interface":"eth0"}})}()
 s:=&Server{Demo:true};w:=httptest.NewRecorder();s.tuningAPI(w,httptest.NewRequest("GET","/api/tuning?interface=eth0",nil));if w.Code!=200 {t.Fatalf("%d: %s",w.Code,w.Body.String())};var value map[string]any;if json.Unmarshal(w.Body.Bytes(),&value)!=nil||value["installed"]!=true {t.Fatal(w.Body.String())};request:=<-received;if request["action"]!="status"||request["interface"]!="eth0" {t.Fatal(request)}
}
func TestTuningRejectsInvalidAction(t *testing.T){
 s:=&Server{};w:=httptest.NewRecorder();s.tuningAPI(w,httptest.NewRequest("POST","/api/tuning",strings.NewReader(`{"action":"run-shell","revision":"0000000000000000000000000000000000000000000000000000000000000000"}`)));if w.Code!=400 {t.Fatal(w.Code)}
}

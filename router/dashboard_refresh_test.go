package main

import (
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestDashboardSessionMigrationAcceptsExistingCookie(t *testing.T){
 dir:=t.TempDir();secret:=strings.Repeat("ab",32)
 raw,_:=json.Marshal(dashboardSessionRecord{CredentialHash:fmt.Sprintf("%x",sha256.Sum256([]byte("password"))),Session:secret})
 if err:=os.WriteFile(filepath.Join(dir,"dashboard-session.json"),raw,0600);err!=nil{t.Fatal(err)}
 session,err:=dashboardSession(dir,"password");if err!=nil||session!=secret{t.Fatal("migration rotated session",err)}
 server:=&Server{session:session,Engine:&Engine{Current:Config{}}}
 request:=httptest.NewRequest("GET","http://localhost/api/config",nil);request.AddCookie(&http.Cookie{Name:"natdeck_session",Value:secret})
 response:=httptest.NewRecorder();server.handler(response,request);if response.Code!=200{t.Fatal("existing cookie rejected",response.Code)}
 session,err=dashboardSession(dir,"replacement");if err!=nil{t.Fatal(err)}
 server.session=session;response=httptest.NewRecorder();server.handler(response,request);if response.Code!=401{t.Fatal("old cookie survived password change")}
}

func TestDashboardBuildManifestPublicAndUncached(t *testing.T){
 server:=&Server{}
 response:=httptest.NewRecorder();server.handler(response,httptest.NewRequest("GET","http://localhost/dashboard-version.json",nil))
 var build struct{Version string `json:"version"`}
 if response.Code!=200||json.Unmarshal(response.Body.Bytes(),&build)!=nil||len(build.Version)!=64||response.Header().Get("Cache-Control")!="no-store"{t.Fatal("invalid update manifest",response.Code)}
}

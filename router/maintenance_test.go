package main
import("net/http";"net/http/httptest";"strings";"testing")
func TestMaintenanceRequiresLoginAndBlocksPreviewMutations(t *testing.T){
 s:=&Server{session:"expected",PublicHosts:map[string]bool{},Demo:true}
 for _,path:=range []string{"/api/maintenance","/api/maintenance/file?id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}{r:=httptest.NewRequest("GET","http://localhost"+path,nil);w:=httptest.NewRecorder();s.handler(w,r);if w.Code!=401{t.Fatalf("unauthenticated %s: %d",path,w.Code)}}
 r:=httptest.NewRequest("POST","http://localhost/api/maintenance",strings.NewReader(`{"action":"install"}`));r.AddCookie(&http.Cookie{Name:"natdeck_session",Value:"expected"});w:=httptest.NewRecorder();s.handler(w,r);if w.Code!=403{t.Fatalf("preview install: %d",w.Code)}
}

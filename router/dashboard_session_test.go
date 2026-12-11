package main

import (
 "os"
 "path/filepath"
 "testing"
)

func TestDashboardSessionSurvivesRestartAndPasswordChange(t *testing.T){
 dir:=t.TempDir();first,err:=dashboardSession(dir,"old");if err!=nil{t.Fatal(err)}
 again,err:=dashboardSession(dir,"old");if err!=nil||again!=first{t.Fatal("restart invalidated login",err)}
 changed,err:=dashboardSession(dir,"new");if err!=nil||changed==first{t.Fatal("password change retained login",err)}
 info,err:=os.Stat(filepath.Join(dir,"dashboard-session.json"));if err!=nil||info.Mode().Perm()!=0600{t.Fatal("session permissions",err)}
 if err=os.Chmod(filepath.Join(dir,"dashboard-session.json"),0644);err!=nil{t.Fatal(err)}
 if _,err=dashboardSession(dir,"new");err==nil{t.Fatal("unsafe permissions accepted")}
}

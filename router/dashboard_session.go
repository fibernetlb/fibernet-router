package main

import (
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
)

type dashboardSessionRecord struct {
 CredentialHash string `json:"credentialHash"`
 Session string `json:"session"`
}

// Keep the existing eight-hour browser cookie across dashboard deployments.
// A password change invalidates the stored session. Never expose it in APIs.
func dashboardSession(dir, token string) (string,error) {
 hash:=fmt.Sprintf("%x",sha256.Sum256([]byte(token)))
 path:=filepath.Join(dir,"dashboard-session.json")
 raw,err:=os.ReadFile(path)
 if err==nil {
  info,e:=os.Lstat(path);if e!=nil{return "",e}
  if !info.Mode().IsRegular()||info.Mode().Perm()&0077!=0{return "",fmt.Errorf("dashboard session file must be private and regular")}
  var record dashboardSessionRecord
  if json.Unmarshal(raw,&record)!=nil{return "",fmt.Errorf("invalid dashboard session file")}
  secret,e:=hex.DecodeString(record.Session)
  if e!=nil||len(secret)!=32{return "",fmt.Errorf("invalid dashboard session secret")}
  if record.CredentialHash==hash{return record.Session,nil}
 } else if !os.IsNotExist(err){return "",err}
 secret:=make([]byte,32);if _,err=rand.Read(secret);err!=nil{return "",err}
 record:=dashboardSessionRecord{CredentialHash:hash,Session:hex.EncodeToString(secret)}
 raw,err=json.Marshal(record);if err!=nil{return "",err}
 tmp,err:=os.CreateTemp(dir,".dashboard-session-");if err!=nil{return "",err}
 defer os.Remove(tmp.Name())
 if _,err=tmp.Write(raw);err!=nil{tmp.Close();return "",err}
 if err=tmp.Close();err!=nil{return "",err}
 if err=os.Rename(tmp.Name(),path);err!=nil{return "",err}
 return record.Session,nil
}

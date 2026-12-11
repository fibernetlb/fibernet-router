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
 "strings"
 "time"
)

var errNATOrderConflict=errors.New("Source NAT settings changed; reload before reordering")
func sourceNATOrderRevision(c Config)string{raw,_:=json.Marshal(c);sum:=sha256.Sum256(raw);return hex.EncodeToString(sum[:])}
func reorderedSourceNATConfig(c Config,names []string)(Config,error){
 if len(names)!=len(c.SourceNATRules){return c,errors.New("reorder must include every saved Source NAT rule exactly once")}
 byName:=map[string]SourceNATRule{};for _,r:=range c.SourceNATRules{byName[r.Name]=r}
 rows:=make([]SourceNATRule,0,len(names));for _,name:=range names{r,ok:=byName[name];if !ok{return c,errors.New("reorder contains a missing or duplicate rule")};rows=append(rows,r);delete(byName,name)}
 c.SourceNATRules=rows;c.SourceNATOrderByPosition=true;return sourceNATPositionConfig(c),nil
}

// This transaction changes only the order of committed rules. The existing
// journal and a private backup restore native and WireOS state on failure.
func(s *Server)applySourceNATOrder(ctx context.Context,revision string,names []string)(returnErr error){
 if s.Demo{return errors.New("read-only preview cannot apply Source NAT order")}
 e:=s.Engine;e.mu.Lock();defer e.mu.Unlock()
 if e.Pending!=nil{return errors.New("finish the pending network change before reordering")}
 if revision!=sourceNATOrderRevision(e.Current){return errNATOrderConflict}
 original:=e.Current;next,err:=reorderedSourceNATConfig(original,names);if err!=nil{return err}
 defer func(){returnErr=e.protectedError(returnErr,original,next)}()
 if err=ctx.Err();err!=nil{return err};if same(original,next){return nil}
 next=e.normalize(next);if err=validate(next);err!=nil{return err}
 plan,err:=e.plan(next);if err!=nil{return err}
 plan,err=asnRefreshPlan(plan,original,next);if err!=nil{return errors.New(strings.ReplaceAll(err.Error(),"ASN refresh","Source NAT reorder"))}
 review:=s.AuxiliaryConfigReview;if review==nil{review=reviewAuxiliaryConfig}
 if err=review(ctx,next,true);err!=nil{return err}
 raw,err:=json.Marshal(original);if err!=nil{return err}
 dir:=filepath.Join(e.Dir,"source-nat-order-backups");if err=os.MkdirAll(dir,0700);err!=nil{return err}
 if err=os.WriteFile(filepath.Join(dir,time.Now().UTC().Format("20060102T150405.000000000Z")+".json"),raw,0600);err!=nil{return err}
 if err=ctx.Err();err!=nil{return err}
 if _,err=e.applyPlanGuardModeLocked(plan,next,original,true);err!=nil{return err}
 rollback:=func(cause error)error{
  saveErr:=e.save("config.json",original);undoErr:=e.rollbackLocked()
  restoreCtx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel();wireErr:=review(restoreCtx,original,false)
  return fmt.Errorf("reorder failed: %w; rollback config=%v native=%v WireOS=%v",cause,saveErr,undoErr,wireErr)
 }
 if err=ctx.Err();err!=nil{return rollback(err)}
 if err=e.save("config.json",next);err!=nil{return rollback(err)}
 if err=review(ctx,next,false);err!=nil{return rollback(err)}
 if err=ctx.Err();err!=nil{return rollback(err)}
 if err=os.Remove(filepath.Join(e.Dir,"pending.json"));err!=nil{return rollback(err)}
 e.Current=next;e.Pending=nil;e.cleanupSourceNATLocked(original,next);return nil
}

func(s *Server)sourceNATOrderAPI(w http.ResponseWriter,r *http.Request)bool{
 if r.URL.Path!="/api/source-nat/order"{return false}
 if r.Method=="GET"{e:=s.Engine;e.mu.Lock();defer e.mu.Unlock();names:=[]string{};for _,rule:=range e.Current.SourceNATRules{names=append(names,rule.Name)};reply(w,map[string]any{"revision":sourceNATOrderRevision(e.Current),"names":names,"readOnly":s.Demo});return true}
 if r.Method!="POST"{fail(w,405,errors.New("use GET or POST"));return true}
 if s.Demo{fail(w,403,errors.New("read-only preview cannot apply Source NAT order"));return true}
 var body struct{Revision string `json:"revision"`;Names []string `json:"names"`}
 if err:=decode(w,r,&body);err!=nil{fail(w,400,err);return true}
 ctx,cancel:=context.WithTimeout(r.Context(),30*time.Second);defer cancel()
 if err:=s.applySourceNATOrder(ctx,body.Revision,body.Names);err!=nil{code:=400;if errors.Is(err,errNATOrderConflict){code=409};fail(w,code,err);return true}
 reply(w,map[string]bool{"ok":true,"applied":true});return true
}

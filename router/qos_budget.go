package main

import (
 "errors"
 "fmt"
 "math"
 "strings"
 "time"
 "encoding/json"
)

// IDs identify records; slots identify finite Linux class/qdisc handles per NIC.
// There is no application-level rule count cap.
func qosSlot(r QoSTrafficRule)int{if r.Slot>0{return r.Slot};return r.ID}
func qosTotal(r QoSTrafficRule)float64{if r.TotalMbps>0{return r.TotalMbps};return r.MaximumMbps}
func qosMaximum(r QoSTrafficRule)float64{if r.MaximumMbps==0{return qosTotal(r)};return r.MaximumMbps}
func qosThreshold(r QoSTrafficRule)int{if r.ActivationPercent==0{return 80};return r.ActivationPercent}
func qosBudgetKey(r QoSTrafficRule)string{return r.Provider+"/"+r.Client}
type qosBudget struct{Provider,Client,Context string;Group int;Total float64;Rows []QoSTrafficRule;Returns []string}
func qosBudgetGroups(rows []QoSTrafficRule)[]qosBudget{
 out:=[]qosBudget{};index:=map[string]int{}
 for _,r:=range rows{if r.Disabled{continue};key:=qosBudgetKey(r);i,ok:=index[key];if !ok{i=len(out);index[key]=i;group:=r.Group;if group==0{group=1};out=append(out,qosBudget{Provider:r.Provider,Client:r.Client,Context:r.ProviderContext,Group:group,Total:qosTotal(r)})};g:=&out[i];g.Rows=append(g.Rows,r)
  for _,name:=range r.WireOSReturns{seen:=false;for _,old:=range g.Returns{if old==name{seen=true}};if !seen{g.Returns=append(g.Returns,name)}}
 };return out
}
func validateQoSBudgets(rows []QoSTrafficRule)error{
 providers:=map[string]string{}
 for _,r:=range rows{for _,v:=range []float64{r.MinimumMbps,r.MaximumMbps,r.TotalMbps}{if math.IsNaN(v)||math.IsInf(v,0){return errors.New("bandwidth must be finite")}};if r.MaximumMbps<0||r.TotalMbps<0||qosMaximum(r)>qosTotal(r){return errors.New("rule maximum cannot exceed its provider total")};if r.Disabled{continue};if client,ok:=providers[r.Provider];ok&&client!=r.Client{return errors.New("a shared provider budget must use one client egress interface")};providers[r.Provider]=r.Client}
 for _,g:=range qosBudgetGroups(rows){minimum:=0.000001;for _,r:=range g.Rows{if qosTotal(r)!=g.Total{return errors.New("rules on the same provider must share the same total bandwidth")};minimum+=r.MinimumMbps};if minimum>g.Total{return errors.New("minimum shares exceed the shared provider total")}}
 return nil
}
func allocateQoSSlots(rows,previous []QoSTrafficRule)([]QoSTrafficRule,error){
 out:=append([]QoSTrafficRule(nil),rows...);used:=map[string]map[int]bool{};groups:=map[string]map[int]bool{};known:=map[string]int{};oldByID:=map[int]QoSTrafficRule{}
 reserve:=func(m map[string]map[int]bool,dev string,id int){if m[dev]==nil{m[dev]=map[int]bool{}};m[dev][id]=true}
 for _,r:=range previous{if qosSlot(r)>0&&qosSlot(r)<=32254{reserve(used,r.Client,qosSlot(r))};if r.Group>0{reserve(groups,r.Client,r.Group);known[qosBudgetKey(r)]=r.Group};oldByID[r.ID]=r}
 take:=func(m map[string]map[int]bool,dev string,preferred,max int)(int,error){if preferred>0&&preferred<=max&&!m[dev][preferred]{reserve(m,dev,preferred);return preferred,nil};for i:=1;i<=max;i++{if !m[dev][i]{reserve(m,dev,i);return i,nil}};return 0,errors.New("Linux QoS class handle capacity reached on "+dev)}
 for i:=range out{r:=&out[i];if old,ok:=oldByID[r.ID];ok&&old.Client==r.Client{r.Slot=qosSlot(old)}else{slot,err:=take(used,r.Client,r.ID,32254);if err!=nil{return nil,err};r.Slot=slot};if group:=known[qosBudgetKey(*r)];group>0{r.Group=group}else{group,err:=take(groups,r.Client,0,4095);if err!=nil{return nil,err};known[qosBudgetKey(*r)]=group;r.Group=group};if r.TotalMbps==0{r.TotalMbps=r.MaximumMbps};if r.ActivationPercent==0{r.ActivationPercent=80}}
 return out,nil
}
func qosGroupClass(g qosBudget)string{return fmt.Sprintf("7100:%x",0x1000+g.Group)}
func qosFallbackClass(g qosBudget)string{return fmt.Sprintf("7100:%x",0xa000+g.Group)}
func qosClassCommand(dev,parent,id string,rate,ceil float64,priority int)Command{return cmd("tc","class","replace","dev",dev,"parent",parent,"classid",id,"htb","rate",fmt.Sprintf("%.6fmbit",rate),"ceil",fmt.Sprintf("%.6fmbit",ceil),"burst","32k","cburst","32k","prio",fmt.Sprint(priority),"quantum","1514")}
func qosBudgetCommands(g qosBudget,active map[int]bool)[]Command{
 boosted:=0;floors:=0.000001;for _,r:=range g.Rows{floors+=r.MinimumMbps;if active[r.ID]{boosted++}}
 spare:=math.Max(0,g.Total-floors);out:=[]Command{};normalCount:=len(g.Rows)-boosted+1
 for _,r:=range g.Rows{share:=spare/float64(len(g.Rows)+1);priority:=r.Priority;if boosted>0{priority=7;share=spare*.1/float64(normalCount);if active[r.ID]{priority=0;share=spare*.9/float64(boosted)}};rate:=math.Min(qosMaximum(r),r.MinimumMbps+share);out=append(out,qosClassCommand(r.Client,qosGroupClass(g),qosRuleClass(r),rate,qosMaximum(r),priority))}
 fallback:=0.000001+spare/float64(len(g.Rows)+1);priority:=4;if boosted>0{fallback=0.000001+spare*.1/float64(normalCount);priority=7};return append(out,qosClassCommand(g.Client,qosGroupClass(g),qosFallbackClass(g),fallback,g.Total,priority))
}
func(s *Server)qosTCBatch(commands []Command)error{if len(commands)==0{return nil};var b strings.Builder;for _,c:=range commands{if len(c.Args)<2||c.Args[0]!="tc"{return errors.New("invalid QoS batch")};b.WriteString(strings.Join(c.Args[1:]," ")+"\n")};_,err:=s.Engine.Run(Command{Args:[]string{"tc","-batch","-"},Input:b.String()});return err}
func(s *Server)configureQoSTrafficRules(rows,previous []QoSTrafficRule)(returnErr error){
 assigned,err:=allocateQoSSlots(rows,previous);if err!=nil{return err};copy(rows,assigned);if err=validateQoSTrafficRules(rows);err!=nil{return err}
 resolved,err:=resolvedQoSTrafficRules(rows,s.Engine.Current);if err!=nil{return err};providers:=[]string{};for _,r:=range resolved{if !r.Disabled{providers=append(providers,r.Provider)}};contexts,err:=s.qosProviderContexts(providers);if err!=nil{return err};for i:=range resolved{resolved[i].ProviderContext=contexts[resolved[i].Provider]}
 exists,err:=s.qosTrafficTableExists();if err!=nil{return err};nft:=qosTrafficNFT(resolved,exists);if nft!=""{if _,err=s.Engine.Run(Command{Args:[]string{"nft","-c","-f","-"},Input:nft});err!=nil{return err}}
 // Ownership inspection precedes every queue mutation; the shared root is retained.
 checked:=map[string]bool{};inventory:=map[string][]qosClassStat{};oldParents:=map[string]string{};owned:=map[string]bool{}
 for _,g:=range qosBudgetGroups(previous){owned[g.Client+"/"+qosGroupClass(g)]=true;owned[g.Client+"/"+qosFallbackClass(g)]=true;for _,r:=range g.Rows{oldParents[r.Client+"/"+qosRuleClass(r)]=qosGroupClass(g)}}
 for _,r:=range previous{owned[r.Client+"/"+qosRuleClass(r)]=true}
 groups:=qosBudgetGroups(resolved)
 for _,g:=range groups{for _,dev:=range append([]string{g.Provider,g.Client},g.Returns...){if checked[dev]{continue};checked[dev]=true;out,e:=s.Engine.Run(cmd("ip","-j","link","show","dev",dev));if e!=nil{return e};var links []struct{Flags []string};if json.Unmarshal([]byte(out),&links)!=nil||len(links)!=1||!strings.Contains(" "+strings.Join(links[0].Flags," ")+" "," UP "){return fmt.Errorf("interface %s is disabled or unavailable",dev)}}
  if _,ok:=inventory[g.Client];!ok{root,e:=s.qosRoot(g.Client);if e!=nil{return e};if root=="empty"{inventory[g.Client]=[]qosClassStat{}}else{out,e:=s.Engine.Run(cmd("tc","-s","class","show","dev",g.Client,"parent",qosHandle));if e!=nil{return e};classes,e:=qosClassCounters(out);if e!=nil{return e};inventory[g.Client]=classes}}
  ids:=[]string{qosGroupClass(g),qosFallbackClass(g)};for _,r:=range g.Rows{ids=append(ids,qosRuleClass(r))};for _,id:=range ids{for _,c:=range inventory[g.Client]{if c.Handle==id&&!owned[g.Client+"/"+id]{return fmt.Errorf("class %s already exists outside saved QoS rules",id)}}}
 }
 created:=[]struct{dev,id string}{};defer func(){if returnErr!=nil{for i:=len(created)-1;i>=0;i--{c:=created[i];_,_=s.Engine.Run(cmd("tc","class","del","dev",c.dev,"classid",c.id))}}}()
 roots:=map[string]bool{};commands:=[]Command{}
 add:=func(dev,id string){for _,c:=range inventory[dev]{if c.Handle==id{return}};created=append(created,struct{dev,id string}{dev,id})}
 for _,g:=range groups{if !roots[g.Client]{roots[g.Client]=true;root,e:=s.qosRoot(g.Client);if e!=nil{return e};if root=="empty"{if _,err=s.Engine.Run(cmd("tc","qdisc","add","dev",g.Client,"root","handle",qosHandle,"htb","default","0","direct_qlen","1000"));err!=nil{return err}}}
  add(g.Client,qosGroupClass(g));commands=append(commands,qosClassCommand(g.Client,qosHandle,qosGroupClass(g),g.Total,g.Total,0));commands=append(commands,qosBudgetCommands(g,nil)...)
  for _,r:=range g.Rows{key:=r.Client+"/"+qosRuleClass(r);if parent:=oldParents[key];parent!=""&&parent!=qosGroupClass(g){if _,err=s.Engine.Run(cmd("tc","class","del","dev",r.Client,"classid",qosRuleClass(r)));err!=nil{return err}};add(r.Client,qosRuleClass(r));commands=append(commands,cmd("tc","qdisc","replace","dev",r.Client,"parent",qosRuleClass(r),"handle",fmt.Sprintf("%x:",0x8200+qosSlot(r)),"fq_codel","limit","2048","target","5ms","interval","100ms"))}
  add(g.Client,qosFallbackClass(g));commands=append(commands,cmd("tc","qdisc","replace","dev",g.Client,"parent",qosFallbackClass(g),"handle",fmt.Sprintf("%x:",0x1000+g.Group),"fq_codel","limit","2048","target","5ms","interval","100ms"))
 }
 if err=s.qosTCBatch(commands);err!=nil{return err};if nft!=""{if _,err=s.Engine.Run(Command{Args:[]string{"nft","-f","-"},Input:nft});err!=nil{return err}}
 keep:=map[string]bool{};for _,g:=range groups{keep[g.Client+"/"+qosGroupClass(g)]=true;keep[g.Client+"/"+qosFallbackClass(g)]=true;for _,r:=range g.Rows{keep[r.Client+"/"+qosRuleClass(r)]=true}}
 for _,r:=range previous{if !keep[r.Client+"/"+qosRuleClass(r)]{if root,e:=s.qosRoot(r.Client);e==nil&&root=="owned"{_,_=s.Engine.Run(cmd("tc","class","del","dev",r.Client,"classid",qosRuleClass(r)))}}}
 for _,g:=range qosBudgetGroups(previous){if !keep[g.Client+"/"+qosGroupClass(g)]{_,_=s.Engine.Run(cmd("tc","class","del","dev",g.Client,"classid",qosFallbackClass(g)));_,_=s.Engine.Run(cmd("tc","class","del","dev",g.Client,"classid",qosGroupClass(g)))}}
 return nil
}

type qosProviderSample struct{Previous InterfaceMetric;At time.Time;Mbps float64}
type qosTrafficRuleMonitor struct{Rows []QoSTrafficRule;Providers map[string]qosProviderSample;Active map[int]bool;LowSince map[int]time.Time}
func(s *Server)resetQoSRuleMonitor(rows []QoSTrafficRule){resolved,err:=resolvedQoSTrafficRules(rows,s.Engine.Current);if err!=nil{s.QoSRulesError=err.Error();return};s.QoSRuleMonitor=&qosTrafficRuleMonitor{Rows:resolved,Providers:map[string]qosProviderSample{},Active:map[int]bool{},LowSince:map[int]time.Time{}}}
func(s *Server)qosRuleState()(map[int]bool,map[string]float64){active:=map[int]bool{};rates:=map[string]float64{};if q:=s.QoSRuleMonitor;q!=nil{for id,v:=range q.Active{active[id]=v};for name,v:=range q.Providers{rates[name]=v.Mbps}};return active,rates}
// Existing sampler drives the controller. No extra ticker, conntrack scan or polling process.
func(s *Server)observeQoSRuleBudgets(m Metrics){
 s.Engine.mu.Lock();defer s.Engine.mu.Unlock();q:=s.QoSRuleMonitor;if q==nil||s.Demo{return}
 current:=map[string]InterfaceMetric{};for _,v:=range m.Interfaces{current[v.Name]=v};sampled:=map[string]bool{};valid:=map[string]bool{}
 for _,g:=range qosBudgetGroups(q.Rows){if !sampled[g.Provider]{sampled[g.Provider]=true;c,ok:=current[g.Provider];old:=q.Providers[g.Provider];if !ok{s.QoSRulesError="QoS provider missing: "+g.Provider;continue};dt:=m.At.Sub(old.At).Seconds();next:=qosProviderSample{Previous:c,At:m.At,Mbps:old.Mbps};if !old.At.IsZero()&&dt>0&&dt<=30&&c.Index==old.Previous.Index&&c.RxBytes>=old.Previous.RxBytes{next.Mbps=float64(c.RxBytes-old.Previous.RxBytes)*8/dt/1e6;valid[g.Provider]=true};q.Providers[g.Provider]=next};if !valid[g.Provider]{for _,r:=range g.Rows{delete(q.LowSince,r.ID)};continue}
  desired:=map[int]bool{};changed:=false;rate:=q.Providers[g.Provider].Mbps
  for _,r:=range g.Rows{active:=q.Active[r.ID];if rate>=g.Total*float64(qosThreshold(r))/100{active=true;delete(q.LowSince,r.ID)}else if active&&rate<g.Total*float64(qosThreshold(r)-10)/100{since:=q.LowSince[r.ID];if since.IsZero(){q.LowSince[r.ID]=m.At}else if m.At.Sub(since)>=10*time.Second{active=false}}else{delete(q.LowSince,r.ID)};desired[r.ID]=active;if active!=q.Active[r.ID]{changed=true}}
  if !changed{continue};if err:=s.qosTCBatch(qosBudgetCommands(g,desired));err!=nil{s.QoSRulesError="QoS priority switch failed: "+err.Error();if undo:=s.qosTCBatch(qosBudgetCommands(g,q.Active));undo!=nil{s.QoSRulesError+="; previous allocation could not be fully restored"};continue};for _,r:=range g.Rows{q.Active[r.ID]=desired[r.ID]};s.QoSRulesError=""
 }
}

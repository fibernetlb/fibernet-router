package main

import("encoding/json";"strings";"testing")

func TestSourceNATPositionPriorityAndLegacy(t *testing.T){
 c:=overlappingNATFixture();legacy:=sourceNATNFT(c);original,_:=json.Marshal(c)
 if !strings.Contains(legacy,"Specific destinations"){t.Fatal(legacy)}
 c.SourceNATOrderByPosition=true;c.PolicyRules=[]PolicyRule{{Priority:1},{Priority:3}}
 c.SourceNATRules=append([]SourceNATRule{{Name:"NAT only"}},c.SourceNATRules...)
 c.SourceNATRules[2].Disabled=true
 if got:=sourceNATPositionPriorities(c);!same(got,[]int{2,4,5}){t.Fatal(got)}
 normalized:=sourceNATPositionConfig(c);if normalized.SourceNATRules[1].RoutingPriority!=4||normalized.SourceNATRules[2].RoutingPriority!=5{t.Fatal(normalized.SourceNATRules)}
 if c.SourceNATRules[1].RoutingPriority!=20||c.SourceNATRules[2].RoutingPriority!=5{t.Fatal("normalizing mutated caller")}
 all:=allPolicyRules(c);if all[2].Priority!=4||all[3].Priority!=5{t.Fatal(all)}
 var restored Config;raw,_:=json.Marshal(normalized);json.Unmarshal(raw,&restored);if !restored.SourceNATOrderByPosition||!same(sourceNATPositionPriorities(restored),[]int{2,4,5}){t.Fatal("order did not persist")}
 var old Config;json.Unmarshal(original,&old);if sourceNATNFT(old)!=legacy{t.Fatal("legacy behavior changed")}
}

func TestKernelSourceNATRowOrderLifecycle(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=combinedNATFixture();c.Addresses=[]Address{{Interface:"lan0",CIDR:"10.10.0.1/30"},{Interface:"eth0.2746",CIDR:"10.190.227.130/30"}}
 c.Routes=append(c.Routes,Route{Destination:"95.214.213.0/24",Gateway:"10.10.0.2",Interface:"lan0",Metric:100},Route{Destination:"100.100.60.0/22",Gateway:"10.10.0.2",Interface:"lan0",Metric:100})
 second:=c.SourceNATRules[0];second.Name="Fallback";second.Destinations=[]string{"0.0.0.0/0"};second.PublicIP="95.214.213.101";second.RoutingPriority=1
 c.SourceNATRules=append(c.SourceNATRules,second)
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 check:=func(first,second string){t.Helper();text:=mustRun(t,cmd("nft","list","table","ip",sourceNATTable));a,b:=strings.Index(text,"comment \""+first+"\""),strings.Index(text,"comment \""+second+"\"");if a<0||b<0||a>b{t.Fatal(text)}}
 check("Fallback","Facebook Farahnet")
 c.SourceNATOrderByPosition=true
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e);check("Facebook Farahnet","Fallback")
 if e.Current.SourceNATRules[0].RoutingPriority!=1||e.Current.SourceNATRules[1].RoutingPriority!=2{t.Fatal(e.Current.SourceNATRules)}
 reversed:=e.Current;reversed.SourceNATRules=[]SourceNATRule{e.Current.SourceNATRules[1],e.Current.SourceNATRules[0]}
 if _,err:=e.apply(reversed);err!=nil{t.Fatal(err)};check("Fallback","Facebook Farahnet")
 if err:=e.rollbackLocked();err!=nil{t.Fatal(err)};check("Facebook Farahnet","Fallback")
 if !e.Current.SourceNATOrderByPosition||e.Current.SourceNATRules[0].RoutingPriority!=1{t.Fatal("rollback lost row order")}
 if err:=e.restoreManaged();err!=nil{t.Fatal(err)};check("Facebook Farahnet","Fallback")
}

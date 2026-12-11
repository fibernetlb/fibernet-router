package main

import("context";"errors";"os";"path/filepath";"strings";"testing")

func TestReorderRequiresExactSavedNames(t *testing.T){
 c:=overlappingNATFixture();rev:=sourceNATOrderRevision(c)
 for _,names:=range [][]string{nil,{"Broad fallback"},{"Broad fallback","Broad fallback"},{"Broad fallback","Missing"}}{if _,err:=reorderedSourceNATConfig(c,names);err==nil{t.Fatal("invalid order accepted",names)}}
 next,err:=reorderedSourceNATConfig(c,[]string{"Specific destinations","Broad fallback"});if err!=nil||!next.SourceNATOrderByPosition||next.SourceNATRules[0].RoutingPriority!=1{t.Fatal(next,err)}
 if sourceNATOrderRevision(c)!=rev{t.Fatal("mutated saved config")}
 if same(c,next){t.Fatal("revision did not change")}
}

func TestKernelSourceNATDirectOrderCommitAndRollback(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=combinedNATFixture();c.Addresses=[]Address{{Interface:"lan0",CIDR:"10.10.0.1/30"},{Interface:"eth0.2746",CIDR:"10.190.227.130/30"}}
 c.Routes=append(c.Routes,Route{Destination:"95.214.213.0/24",Gateway:"10.10.0.2",Interface:"lan0",Metric:100},Route{Destination:"100.100.60.0/22",Gateway:"10.10.0.2",Interface:"lan0",Metric:100})
 broad:=c.SourceNATRules[0];broad.Name="Fallback";broad.Destinations=[]string{"0.0.0.0/0"};broad.PublicIP="95.214.213.101";broad.RoutingPriority=1;c.SourceNATRules=append(c.SourceNATRules,broad)
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 cleanupCalls:=0;e.NATCleanup=func(context.Context,Config,Config)(NATCleanupReport,error){cleanupCalls++;return NATCleanupReport{},nil};failSync:=false;reviews,syncs:=0,0
 s:=&Server{Engine:e,AuxiliaryConfigReview:func(ctx context.Context,next Config,review bool)error{if review{reviews++}else{syncs++;if failSync{failSync=false;return errors.New("simulated WireOS sync failure")}};return nil}}
 oldRev:=sourceNATOrderRevision(e.Current)
 names:=[]string{"Facebook Farahnet","Fallback"}
 if err:=s.applySourceNATOrder(context.Background(),oldRev,names);err!=nil{t.Fatal(err)}
 if e.Pending!=nil||!e.Current.SourceNATOrderByPosition||e.Current.SourceNATRules[0].RoutingPriority!=1||e.Current.SourceNATRules[1].RoutingPriority!=2{t.Fatal("not committed immediately",e.Current.SourceNATRules)}
 saved,err:=os.ReadFile(filepath.Join(e.Dir,"config.json"));if err!=nil||!strings.Contains(string(saved),`"sourceNATOrderByPosition": true`){t.Fatal(string(saved),err)}
 if _,err=os.Stat(filepath.Join(e.Dir,"pending.json"));!os.IsNotExist(err){t.Fatal("left manual confirmation pending",err)}
 if err=s.applySourceNATOrder(context.Background(),oldRev,names);!errors.Is(err,errNATOrderConflict){t.Fatal("stale reorder accepted",err)}
 committed:=e.Current;native:=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable))
 failSync=true;if err=s.applySourceNATOrder(context.Background(),sourceNATOrderRevision(e.Current),[]string{"Fallback","Facebook Farahnet"});err==nil{t.Fatal("WireOS failure accepted")}
 if !same(e.Current,committed)||e.Pending!=nil||native!=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable)){t.Fatal("failed direct order did not restore old state")}
 if cleanupCalls!=1{t.Fatal("cleanup must run once after successful reorder only",cleanupCalls)}
 if reviews!=2||syncs!=3{t.Fatal("WireOS commit and rollback not synchronized",reviews,syncs)}
 if err=e.restoreManaged();err!=nil{t.Fatal("restart restoration",err)}
 if native!=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable)){t.Fatal("saved direct order did not restore")}
}

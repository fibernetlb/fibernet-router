package main

import("encoding/json";"net/http/httptest";"os";"path/filepath";"strings";"testing")
func qosTrafficFixture()QoSTrafficRule{return QoSTrafficRule{ID:1,QoSPriorityRule:QoSPriorityRule{Name:"Web",ASNMatch:ASNMatch{SourceStaticSubnets:[]string{"100.100.100.0/22"},DestinationStaticSubnets:[]string{"203.0.113.0/24"}},TransportMatch:TransportMatch{Protocol:"tcp,udp",SourcePorts:"40000-50000",DestinationPorts:"443"}},Provider:"wan0",Client:"lan0",WireOSReturns:[]string{"wire0"},MinimumMbps:1,MaximumMbps:20,Priority:0}}
func TestQoSTrafficRuleValidationAndNATDirection(t *testing.T){
 r:=qosTrafficFixture();if err:=validateQoSTrafficRules([]QoSTrafficRule{r});err!=nil{t.Fatal(err)}
 for _,change:=range []func(*QoSTrafficRule){func(r *QoSTrafficRule){r.ID=0},func(r *QoSTrafficRule){r.MaximumMbps=-1},func(r *QoSTrafficRule){r.MinimumMbps=21},func(r *QoSTrafficRule){r.Priority=8},func(r *QoSTrafficRule){r.Provider=r.Client},func(r *QoSTrafficRule){r.Protocol="icmp"}}{bad:=r;change(&bad);if validateQoSTrafficRules([]QoSTrafficRule{bad})==nil{t.Fatal("invalid rule accepted",bad)}}
 nft:=qosTrafficNFT([]QoSTrafficRule{r},false);for _,token:=range []string{"priority 299","ip daddr { 100.100.100.0/22 }","ip saddr { 203.0.113.0/24 }","th sport { 443 } th dport { 40000-50000 }","0x71002001","@wireos_1","size 262144"}{if !strings.Contains(nft,token){t.Fatal(token,nft)}}
 for _,forbidden:=range []string{"meta mark set","ct mark set","snat ","dnat ","flush ruleset"," drop"}{if strings.Contains(nft,forbidden){t.Fatal("rule changes routing",forbidden)}}
 r.Protocol="icmp";r.SourcePorts="";r.DestinationPorts="";if strings.Contains(qosTrafficNFT([]QoSTrafficRule{r},false),"meta l4proto tcp meta l4proto icmp"){t.Fatal("ICMP match received contradictory TCP protocol") }
 r.Disabled=true;if qosTrafficNFT([]QoSTrafficRule{r},true)!="delete table inet fiber_qos_rules\n"{t.Fatal("disable changed unrelated tables")}
}
func TestQoSTrafficRulesDisabledSaveRevisionAndPermissions(t *testing.T){
 commands:=0;s:=&Server{Engine:&Engine{Dir:t.TempDir(),Run:func(c Command)(string,error){commands++;if strings.Join(c.Args," ")!="nft -j list tables"{t.Fatalf("disabled rule ran %v",c.Args)};return `{"nftables":[]}`,nil}}}
 r:=qosTrafficFixture();r.Disabled=true
 apply:=func(revision string)*httptest.ResponseRecorder{body,_:=json.Marshal(map[string]any{"revision":revision,"rules":[]QoSTrafficRule{r}});w:=httptest.NewRecorder();s.qosTrafficRulesAPI(w,httptest.NewRequest("POST","/api/qos/rules",strings.NewReader(string(body))));return w}
 if w:=apply("stale");w.Code!=409||commands!=0{t.Fatal("stale save changed queues",w.Code)}
 _,raw,_:=s.loadQoSTrafficRules();if w:=apply(settingsRevision(raw));w.Code!=200{t.Fatal(w.Code,w.Body.String())}
 info,err:=os.Stat(filepath.Join(s.Engine.Dir,"qos-rules.json"));if err!=nil||info.Mode().Perm()!=0600{t.Fatal("unsafe rule persistence",err)}
 rows,raw,err:=s.loadQoSTrafficRules();if err!=nil||len(rows)!=1||!rows[0].Disabled{t.Fatal("disabled rule lost",err)}
 s.Demo=true;if w:=apply(settingsRevision(raw));w.Code!=403{t.Fatal("read-only rule mutated",w.Code)}
}

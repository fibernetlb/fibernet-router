package main

import("strings";"testing")

func TestKernelCombinedNATLifecycle(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=combinedNATFixture();c.Addresses=[]Address{{Interface:"lan0",CIDR:"10.10.0.1/30"},{Interface:"eth0.2746",CIDR:"10.190.227.130/30"}}
 c.Routes=append(c.Routes,Route{Destination:"95.214.213.0/24",Gateway:"10.10.0.2",Interface:"lan0",Metric:100})
 c.VRFClients=[]VRFClientPolicy{{Name:"Prepared provider path",VRF:"vrf-farahnet",Ingress:"lan0",Gateway:"10.10.0.2",Sources:[]string{"95.214.213.0/24"},Priority:11010,DefaultGateway:"10.190.227.129",DefaultInterface:"eth0.2746"}}
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 check:=func(enabled bool){t.Helper()
  nat:=mustRun(t,cmd("nft","list","table","ip",sourceNATTable))
  selector:=mustRun(t,cmd("ip","-4","rule","show"))
  routes:=mustRun(t,cmd("ip","-4","route","show","table","1102"))
  if enabled {if !strings.Contains(nat,"157.240.0.0/16")||!strings.Contains(nat,"95.214.213.100")||!strings.Contains(selector,"0x4e45044e")||!strings.Contains(routes,"100.100.60.0/22"){t.Fatal(nat,selector,routes)}} else if strings.Contains(nat,"snat to")||strings.Contains(selector,"0x4e45044e")||strings.Contains(routes,"100.100.60.0/22"){t.Fatal("disabled combined rule left active resources",nat,selector,routes)}
 }
 check(true)
 changed:=c;changed.SourceNATRules=append([]SourceNATRule{},c.SourceNATRules...);changed.SourceNATRules[0].Disabled=true
 if _,err:=e.apply(changed);err!=nil{t.Fatal(err)};keepForTest(t,e);check(false)
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e);check(true)
 changed=c;changed.SourceNATRules=append([]SourceNATRule{},c.SourceNATRules...);changed.SourceNATRules[0].Destinations=[]string{"31.13.64.0/18"};changed.SourceNATRules[0].Sources=[]string{"100.100.64.0/22"}
 if _,err:=e.apply(changed);err!=nil{t.Fatal(err)};if err:=e.rollbackLocked();err!=nil{t.Fatal(err)};check(true)
 if err:=e.restoreManaged();err!=nil{t.Fatal("restore:",err)};check(true)
 changed=c;changed.SourceNATRules=nil;if _,err:=e.apply(changed);err!=nil{t.Fatal(err)};keepForTest(t,e)
 rules:=mustRun(t,cmd("ip","-4","rule","show"));if strings.Contains(rules,"0x4e45044e"){t.Fatal("removed combined rule left selector")}
 routes:=mustRun(t,cmd("ip","-4","route","show","table","1102"));if strings.Contains(routes,"100.100.60.0/22")||!strings.Contains(routes,"unreachable default"){t.Fatal("removed combined rule damaged VRF inventory",routes)}
}

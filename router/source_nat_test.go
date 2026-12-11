package main
import("errors";"strings";"testing")
func sourceNATFixture()Config{return Config{SourceNATRules:[]SourceNATRule{{Name:"Test client",Source:"100.108.184.3/32",PublicIP:"95.214.212.100",Ingress:"lan0",Egress:[]string{"wan0","wan1"}}}}}
func TestSourceNATValidation(t *testing.T){
 if err:=validateSourceNAT(sourceNATFixture());err!=nil{t.Fatal(err)}
 for _,mutate:=range []func(*Config){
  func(c *Config){c.SourceNATRules[0].PublicIP="100.64.0.1"},
  func(c *Config){c.SourceNATRules[0].PublicIP="192.168.1.1"},
  func(c *Config){c.SourceNATRules[0].PublicIP="255.255.255.255"},
  func(c *Config){c.SourceNATRules[0].Source="0.0.0.0/0"},
  func(c *Config){c.SourceNATRules[0].Source="111.1.1.30/32"},
  func(c *Config){c.SourceNATRules[0].Egress=[]string{"lan0"}},
  func(c *Config){c.SourceNATRules[0].Ingress="lan0; reboot"},
  func(c *Config){c.NAT.Enabled=true},
  func(c *Config){c.NAT.FlowOffload=true},
  func(c *Config){r:=c.SourceNATRules[0];r.Name="Overlap";c.SourceNATRules=append(c.SourceNATRules,r)},
 }{c:=sourceNATFixture();mutate(&c);if validateSourceNAT(c)==nil{t.Fatalf("unsafe config accepted: %+v",c.SourceNATRules)}}
}
func TestSourceNATPauseAndRender(t *testing.T){
 c:=sourceNATFixture();c.VLANs=[]VLAN{{Name:"wan1",Disabled:true}};text:=sourceNATNFT(c)
 if strings.Contains(text,`"wan1"`)||!strings.Contains(text,"snat to 95.214.212.100")||!strings.Contains(text,"priority srcnat - 1"){t.Fatal(text)}
 c.SourceNATRules[0].Disabled=true;if strings.Contains(sourceNATNFT(c),"snat to"){t.Fatal("disabled rule rendered")}
 c.SourceNATRules[0].Disabled=false;c.Interfaces=[]InterfaceState{{Name:"lan0",Disabled:true}};if strings.Contains(sourceNATNFT(c),"snat to"){t.Fatal("disabled ingress rendered")}
}
func TestSourceNATRejectsForeignTable(t *testing.T){
 e:=Engine{Run:func(c Command)(string,error){if len(c.Args)==4{return `{"nftables":[{"table":{"family":"ip","name":"natdeck_snat"}}]}`,nil};return `{"nftables":[{"table":{"family":"ip","name":"natdeck_snat","comment":"foreign"}}]}`,nil}}
 if _,_,err:=e.sourceNATExisting();err==nil{t.Fatal("foreign table accepted")}
 e.Run=func(c Command)(string,error){return "",errors.New("permission denied")};if _,_,err:=e.sourceNATExisting();err==nil{t.Fatal("inspection failure ignored")}
}
func TestSourceNATMultipleSources(t *testing.T){
 c:=sourceNATFixture();legacy:=sourceNATNFT(c)
 c.SourceNATRules[0].Sources=[]string{c.SourceNATRules[0].Source};c.SourceNATRules[0].Source=""
 if err:=validateSourceNAT(c);err!=nil{t.Fatal(err)}
 if sourceNATNFT(c)!=legacy{t.Fatal("single-source list changed legacy packet matching")}
 c.SourceNATRules[0].Sources=[]string{"100.108.184.3/32","100.108.185.0/24"}
 if err:=validateSourceNAT(c);err!=nil{t.Fatal(err)}
 if !strings.Contains(sourceNATNFT(c),"ip saddr { 100.108.184.3/32, 100.108.185.0/24 }"){t.Fatal(sourceNATNFT(c))}
 for _,values:=range [][]string{{"100.108.184.3/32","100.108.184.3/32"},{"100.108.184.0/24","100.108.184.3/32"},{"100.108.184.3/32","111.1.1.30/32"},{"100.108.184.3/32","100.108.185.3/24"},{"::1/128"},{}} {
  c.SourceNATRules[0].Sources=values;if validateSourceNAT(c)==nil{t.Fatalf("invalid source list accepted: %v",values)}
 }
 c.SourceNATRules[0].Sources=[]string{"100.108.184.3/32","100.108.185.0/24"}
 other:=SourceNATRule{Name:"Legacy overlap",Source:"100.108.185.9/32",PublicIP:"95.214.212.101",Ingress:"lan0",Egress:[]string{"wan0"}}
 c.SourceNATRules=append(c.SourceNATRules,other);if err:=validateSourceNAT(c);err!=nil{t.Fatal("different client source selectors rejected",err)}
 c.SourceNATRules[1].Disabled=true;if err:=validateSourceNAT(c);err!=nil{t.Fatal(err)}
 c.SourceNATRules=c.SourceNATRules[:1];c.SourceNATRules[0].Source="100.108.184.3/32";if validateSourceNAT(c)==nil{t.Fatal("ambiguous old/new source fields accepted")}
}
func TestSourceNATSeparateEgress(t *testing.T){
 c:=sourceNATFixture();c.SourceNATRules[0].Egress=[]string{"wan0"}
 other:=SourceNATRule{Name:"Second Internet",Sources:[]string{"100.108.184.0/24"},PublicIP:"95.214.212.101",Ingress:"lan0",Egress:[]string{"wan1"}}
 c.SourceNATRules=append(c.SourceNATRules,other)
 if err:=validateSourceNAT(c);err!=nil{t.Fatal("disjoint Internet interfaces rejected: ",err)}
 c.SourceNATRules[1].Egress=append(c.SourceNATRules[1].Egress,"wan0")
 if err:=validateSourceNAT(c);err!=nil{t.Fatal("different source selectors on shared egress rejected",err)}
 c.SourceNATRules[1].Sources=[]string{c.SourceNATRules[0].Source}
 err:=validateSourceNAT(c);if err==nil||!strings.Contains(err.Error(),"wan0")||!strings.Contains(err.Error(),"Second Internet"){t.Fatal("identical match must identify the rule and interface: ",err)}
 c.SourceNATRules[1].Ingress="lan1";if err:=validateSourceNAT(c);err!=nil{t.Fatal("different client ingress rejected: ",err)}
}
func TestKernelSourceNATSeparateEgress(t *testing.T){
 e:=kernelEngine(t)
 for _,iface:=range []string{"lan0","wan1"}{mustRun(t,cmd("ip","link","add",iface,"type","dummy"));mustRun(t,cmd("ip","link","set",iface,"up"))}
 c:=sourceNATFixture();c.SourceNATRules[0].Egress=[]string{"eth0"};c.SourceNATRules=append(c.SourceNATRules,SourceNATRule{Name:"Second Internet",Sources:[]string{"100.108.184.0/24"},PublicIP:"95.214.212.101",Ingress:"lan0",Egress:[]string{"wan1"}})
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 text:=mustRun(t,cmd("nft","list","table","ip",sourceNATTable));if !strings.Contains(text,"snat to 95.214.212.100")||!strings.Contains(text,"snat to 95.214.212.101"){t.Fatal(text)}
 mustRun(t,cmd("nft","delete","table","ip",sourceNATTable));if err:=e.restoreManaged();err!=nil{t.Fatal(err)}
 if !strings.Contains(mustRun(t,cmd("nft","list","table","ip",sourceNATTable)),"snat to 95.214.212.101"){t.Fatal("second egress did not restore")}
}
func TestKernelSourceNATMultipleSources(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=sourceNATFixture();c.SourceNATRules[0].Egress=[]string{"eth0"};c.SourceNATRules[0].Source="";c.SourceNATRules[0].Sources=[]string{"100.108.184.3/32","100.108.185.0/24"}
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 text:=mustRun(t,cmd("nft","list","table","ip",sourceNATTable));if !strings.Contains(text,"100.108.185.0/24")||!strings.Contains(text,"100.108.184.3"){t.Fatal(text)}
 changed:=sourceNATFixture();changed.SourceNATRules[0].Source="";changed.SourceNATRules[0].Sources=[]string{"100.108.186.0/24"};changed.SourceNATRules[0].Egress=[]string{"eth0"};if _,err:=e.apply(changed);err!=nil{t.Fatal(err)}
 if err:=e.rollbackLocked();err!=nil{t.Fatal(err)}
 text=mustRun(t,cmd("nft","list","table","ip",sourceNATTable));if !strings.Contains(text,"100.108.185.0/24")||strings.Contains(text,"100.108.186.0/24"){t.Fatal("multi-source rollback failed: "+text)}
 mustRun(t,cmd("nft","delete","table","ip",sourceNATTable));if err:=e.restoreManaged();err!=nil{t.Fatal(err)}
 if !strings.Contains(mustRun(t,cmd("nft","list","table","ip",sourceNATTable)),"100.108.185.0/24"){t.Fatal("multi-source boot restore failed")}
}
func TestKernelSourceNATLifecycle(t *testing.T){
 e:=kernelEngine(t)
 mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=sourceNATFixture();c.SourceNATRules[0].Egress=[]string{"eth0"}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)}
 if !strings.Contains(mustRun(t,cmd("nft","list","table","ip",sourceNATTable)),"snat to 95.214.212.100"){t.Fatal("source NAT missing")}
 keepForTest(t,e)
 changed:=sourceNATFixture();changed.SourceNATRules[0].Egress=[]string{"eth0"};changed.SourceNATRules[0].PublicIP="95.214.212.101"
 if _,err:=e.apply(changed);err!=nil{t.Fatal(err)}
 if err:=e.rollbackLocked();err!=nil{t.Fatal(err)}
 if !strings.Contains(mustRun(t,cmd("nft","list","table","ip",sourceNATTable)),"snat to 95.214.212.100"){t.Fatal("rollback did not restore public IP")}
 changed.SourceNATRules[0].Disabled=true
 if _,err:=e.apply(changed);err!=nil{t.Fatal(err)};keepForTest(t,e)
 if strings.Contains(mustRun(t,cmd("nft","list","table","ip",sourceNATTable)),"snat to"){t.Fatal("disabled mapping still matches")}
 mustRun(t,cmd("nft","delete","table","ip",sourceNATTable))
 if err:=e.restoreManaged();err!=nil{t.Fatal(err)}
 if strings.Contains(mustRun(t,cmd("nft","list","table","ip",sourceNATTable)),"snat to"){t.Fatal("boot restore re-enabled disabled mapping")}
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 mustRun(t,cmd("nft","delete","table","ip",sourceNATTable));if err:=e.restoreManaged();err!=nil{t.Fatal(err)}
 if !strings.Contains(mustRun(t,cmd("nft","list","table","ip",sourceNATTable)),"snat to 95.214.212.100"){t.Fatal("boot restore did not recreate mapping")}
}

package main

import("strings";"testing")

func combinedNATFixture() Config {
 c:=vrfPolicyFixture();c.PolicyRules=nil
 c.VLANs=[]VLAN{{Name:"eth0.2746",Parent:"eth0",ID:2746,VRF:"vrf-farahnet"}}
 c.SourceNATRules=[]SourceNATRule{{Name:"Facebook Farahnet",Sources:[]string{"100.100.60.0/22"},Destinations:[]string{"157.240.0.0/16"},RoutingVRF:"vrf-farahnet",RoutingPriority:5,Ingress:"lan0",Egress:[]string{"eth0.2746"},PublicIP:"95.214.213.100"}}
 return c
}
func TestCombinedNATRule(t *testing.T){
 c:=combinedNATFixture();if err:=validateSourceNAT(c);err!=nil{t.Fatal(err)};if err:=validatePolicy(c);err!=nil{t.Fatal(err)};if err:=validateVRFs(c);err!=nil{t.Fatal(err)}
 if len(c.PolicyRules)!=0||len(allPolicyRules(c))!=1{t.Fatal("combined rule must be the only saved object")}
 if nft:=sourceNATNFT(c);!strings.Contains(nft,"ip daddr { 157.240.0.0/16 }"){t.Fatal(nft)}
 if nft:=policyNFT(c);!strings.Contains(nft,"0x4e45044e")||!strings.Contains(nft,"100.100.60.0/22"){t.Fatal(nft)}
 routes,_:=clientObjects(c);if _,ok:=routes["1102/100.100.60.0/22"];!ok{t.Fatal(routes)}
 c.SourceNATRules[0].Disabled=true
 if len(activePolicy(c))!=0||strings.Contains(sourceNATNFT(c),"snat to"){t.Fatal("disabled switch did not pause routing and NAT")}
 routes,_=clientObjects(c);if len(routes)!=0{t.Fatal("disabled rule left derived return route")}
 c=combinedNATFixture();c.SourceNATRules=nil;if len(allPolicyRules(c))!=0{t.Fatal("removed mapping left policy")}
 c=combinedNATFixture();c.SourceNATRules[0].Egress=[]string{"eth0"};if validateSourceNAT(c)==nil{t.Fatal("accepted egress outside selected VRF")}
 c=combinedNATFixture();c.SourceNATRules[0].Destinations=nil;if validateSourceNAT(c)==nil{t.Fatal("combined rule needs explicit destinations")}
 c=combinedNATFixture();c.PolicyRules=[]PolicyRule{{Name:"Other rule",VRF:"vrf-farahnet",Ingress:"lan0",Sources:[]string{"100.100.60.0/22"},Destinations:[]string{"31.13.64.0/18"},Priority:5}};if validatePolicy(c)==nil{t.Fatal("duplicate policy priority accepted")}
}
func TestSourceNATDestinationOverlap(t *testing.T){
 c:=combinedNATFixture();other:=c.SourceNATRules[0];other.Name="Other destinations";other.Destinations=[]string{"31.13.64.0/18"};other.RoutingPriority=6;other.PublicIP="95.214.213.101";c.SourceNATRules=append(c.SourceNATRules,other)
 if err:=validateSourceNAT(c);err!=nil{t.Fatal("disjoint destinations rejected:",err)}
 c.SourceNATRules[1].Destinations=[]string{"157.240.1.0/24"};if err:=validateSourceNAT(c);err!=nil{t.Fatal("ordered overlapping destination rejected",err)}
 c.SourceNATRules[1].Destinations=nil;c.SourceNATRules[1].RoutingVRF="";c.SourceNATRules[1].RoutingPriority=0;if err:=validateSourceNAT(c);err!=nil{t.Fatal("NAT-only fallback after selective rule rejected",err)}
}

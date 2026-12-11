package main

import("strings";"testing")

func overlappingNATFixture()Config{
 c:=combinedNATFixture();broad:=c.SourceNATRules[0];broad.Name="Broad fallback";broad.Sources=[]string{"100.64.0.0/10"};broad.Destinations=[]string{"0.0.0.0/0"};broad.RoutingPriority=20
 selective:=broad;selective.Name="Specific destinations";selective.Sources=[]string{"100.108.184.3/32"};selective.Destinations=[]string{"1.1.1.0/24"};selective.PublicIP="95.214.213.101";selective.RoutingPriority=5
 c.SourceNATRules=[]SourceNATRule{broad,selective};return c
}
func TestSourceNATOrderedOverlap(t *testing.T){
 c:=overlappingNATFixture();if err:=validateSourceNAT(c);err!=nil{t.Fatal(err)}
 if text:=sourceNATNFT(c);strings.Index(text,`comment "Specific destinations"`)>strings.Index(text,`comment "Broad fallback"`){t.Fatal("NAT order does not follow PBR priority",text)}
 if c.SourceNATRules[0].Name!="Broad fallback"{t.Fatal("sorting modified saved configuration")}
 c.SourceNATRules[1]=c.SourceNATRules[0];c.SourceNATRules[1].Name="Duplicate match";if validateSourceNAT(c)==nil{t.Fatal("fully duplicate match accepted")}
}
func TestKernelSourceNATPriorityOrder(t *testing.T){
 kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=overlappingNATFixture();for i:=range c.SourceNATRules{c.SourceNATRules[i].Egress=[]string{"eth0"}}
 text:=sourceNATNFT(c);mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:text})
 installed:=mustRun(t,cmd("nft","list","table","ip",sourceNATTable));if strings.Index(installed,`comment "Specific destinations"`)>strings.Index(installed,`comment "Broad fallback"`){t.Fatal(installed)}
 c.SourceNATRules[0].RoutingPriority=1;text="delete table ip "+sourceNATTable+"\n"+sourceNATNFT(c);mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:text})
 installed=mustRun(t,cmd("nft","list","table","ip",sourceNATTable));if strings.Index(installed,`comment "Broad fallback"`)>strings.Index(installed,`comment "Specific destinations"`){t.Fatal("changed priority not honored",installed)}
}

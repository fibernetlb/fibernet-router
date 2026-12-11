package main

import (
 "encoding/json"
 "strings"
 "testing"
)

func TestFirewallValidation(t *testing.T){
 good:=FirewallRule{Name:"Block QUIC",Protocol:"udp",DestinationPort:443}
 for _,r:=range []FirewallRule{{Name:"bad\nrule",Protocol:"udp",DestinationPort:443},{Name:"bad",Protocol:"udp;accept",DestinationPort:443},{Name:"bad",Protocol:"udp",DestinationPort:65536},{Name:"bad",Protocol:"tcp",DestinationPort:443,Ingress:"eth0;flush ruleset"}} {
  if validateGuards(Config{FirewallRules:[]FirewallRule{r}})==nil {t.Fatalf("accepted invalid rule: %+v",r)}
 }
 c:=Config{FirewallRules:[]FirewallRule{good}};if err:=validateGuards(c);err!=nil {t.Fatal(err)}
 c.NAT.FlowOffload=true;if validateGuards(c)==nil {t.Fatal("offload must not bypass firewall")};c.FirewallRules[0].Disabled=true;if err:=validateGuards(c);err!=nil {t.Fatal(err)}
}

func TestKernelFirewallToggleRollbackAndRestore(t *testing.T){
 e:=kernelEngine(t)
 c:=Config{QUICLearning:&QUICLearning{Interfaces:[]string{"eth0"},TTLSeconds:3600},FirewallRules:[]FirewallRule{{Name:"Selective",Protocol:"udp",DestinationPort:443,TCPObservedOnly:true},{Name:"Global",Protocol:"udp",DestinationPort:443,Disabled:true}}}
 if _,err:=e.apply(c);err!=nil {t.Fatal(err)};keepForTest(t,e)
 clone:=func(c Config)Config{b,_:=json.Marshal(c);var result Config;_ = json.Unmarshal(b,&result);return result}
 enabled:=clone(c);enabled.FirewallRules[1].Disabled=false
 if _,err:=e.apply(enabled);err!=nil {t.Fatal(err)}
 if !strings.Contains(mustRun(t,cmd("nft","list","table","inet",guardTableName)),"Firewall: Global") {t.Fatal("global rule was not enabled")}
 if err:=e.rollbackLocked();err!=nil {t.Fatal(err)}
 if strings.Contains(mustRun(t,cmd("nft","list","table","inet",guardTableName)),"Firewall: Global") {t.Fatal("global toggle rollback failed")}
 disabled:=clone(c);disabled.FirewallRules[0].Disabled=true
 if _,err:=e.apply(disabled);err!=nil {t.Fatal(err)};keepForTest(t,e)
 if strings.Contains(mustRun(t,cmd("nft","list","table","inet",guardTableName)),"counter drop") {t.Fatal("disabled rules still block")}
 mustRun(t,cmd("nft","delete","table","inet",guardTableName))
 if err:=e.restoreGuards(c);err!=nil {t.Fatal(err)}
 if !strings.Contains(mustRun(t,cmd("nft","list","table","inet",guardTableName)),"quic_learned") {t.Fatal("startup restoration failed")}
 if strings.TrimSpace(mustRun(t,cmd("sysctl","-n","net.ipv4.ip_forward")))!="0" {t.Fatal("firewall settings unexpectedly enabled routing")}
}
func TestFirewallUnionRetainsProtectionDuringRollbackWindow(t *testing.T){
 before:=Config{FirewallRules:[]FirewallRule{{Name:"QUIC",Protocol:"udp",DestinationPort:443}}};after:=Config{FirewallRules:[]FirewallRule{{Name:"DNS",Protocol:"udp",DestinationPort:53}}}
 protected:=guardUnion(before,after,before);if len(protected.FirewallRules)!=2 {t.Fatal(protected)}
 rules:=guardNFT(protected);for _,wanted:=range []string{"udp dport 443 counter drop","udp dport 53 counter drop","hook forward"} {if !strings.Contains(rules,wanted) {t.Fatal(rules)}}
 if strings.Contains(rules,"hook input")||strings.Contains(rules,"hook output") {t.Fatal("transit rules must not affect host traffic")}
 disabled:=before;disabled.FirewallRules[0].Disabled=true;if guardNFT(disabled)!="" {t.Fatal("disabled rule remains active")}
}

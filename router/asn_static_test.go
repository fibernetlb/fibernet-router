package main

import("testing";"time")

func TestASNRefreshKeepsStaticAndMultipleASNs(t *testing.T){
 c:=combinedNATFixture();r:=&c.SourceNATRules[0]
 r.SourceASNs=[]uint32{32934,15169};r.DestinationASNs=[]uint32{32934,15169}
 r.SourceStaticSubnets=[]string{"100.100.60.0/22","157.240.1.0/24"}
 r.DestinationStaticSubnets=[]string{"203.0.113.0/24","157.240.1.0/24"}
 r.Sources=[]string{"100.100.60.0/22","157.240.0.0/16"};r.Source="";r.Destinations=[]string{"203.0.113.0/24","157.240.0.0/16"}
 c.PolicyRules=[]PolicyRule{{ASNMatch:r.ASNMatch,Sources:append([]string{},r.Sources...),Destinations:append([]string{},r.Destinations...)}}
 ids,rules:=scheduledASNIDs(c);if len(ids)!=2||rules!=2{t.Fatal(ids,rules)}
 results:=map[uint32]ASNPrefixResult{32934:{ASN:32934,Prefixes:[]string{"157.240.0.0/16"},FetchedAt:time.Now()},15169:{ASN:15169,Prefixes:[]string{"8.8.8.0/24"},FetchedAt:time.Now()}}
 next,changed,err:=refreshedASNConfig(c,results);if err!=nil||changed!=2{t.Fatal(changed,err)}
 has:=func(rows []string,p string)bool{for _,v:=range rows{if v==p{return true}};return false}
 if !has(next.SourceNATRules[0].Sources,"100.100.60.0/22")||!has(next.SourceNATRules[0].Destinations,"8.8.8.0/24"){t.Fatal(next.SourceNATRules)}
 // Withdraw the ASN's covering prefix; the explicit static overlap must return.
 results[32934]=ASNPrefixResult{ASN:32934,Prefixes:[]string{"31.13.64.0/18"},FetchedAt:time.Now()}
 next,_,err=refreshedASNConfig(next,results);if err!=nil{t.Fatal(err)}
 for _,rows:=range [][]string{next.SourceNATRules[0].Sources,next.SourceNATRules[0].Destinations,next.PolicyRules[0].Sources,next.PolicyRules[0].Destinations}{
  if !has(rows,"157.240.1.0/24")||has(rows,"157.240.0.0/16")||!has(rows,"31.13.64.0/18")||!has(rows,"8.8.8.0/24"){t.Fatal("static/learned union incorrect",rows)}
 }
 if !same(c.SourceNATRules[0].SourceStaticSubnets,next.SourceNATRules[0].SourceStaticSubnets)||!same(c.SourceNATRules[0].Destinations,[]string{"203.0.113.0/24","157.240.0.0/16"}){t.Fatal("static data or original config modified")}
 delete(results,15169);if _,_,err=refreshedASNConfig(next,results);err==nil{t.Fatal("partial refresh accepted")}
}

func TestASNStaticValidationAndAllDestinations(t *testing.T){
 if err:=validateASNMatch(ASNMatch{SourceStaticSubnets:[]string{"10.0.0.1/24"}});err==nil{t.Fatal("noncanonical static subnet accepted")}
 got,err:=mergedASNSubnets([]string{"0.0.0.0/0"},[]string{"8.8.8.0/24"});if err!=nil||!same(got,[]string{"0.0.0.0/0"}){t.Fatal(got,err)}
}

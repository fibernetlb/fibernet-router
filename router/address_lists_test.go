package main
import("encoding/json";"strings";"testing";"time")
func addressListFixture()Config{c:=combinedNATFixture();c.AddressLists=[]AddressList{{Name:"Clients",Subnets:[]string{"100.100.60.0/22"}},{Name:"Destinations",Subnets:[]string{"157.240.0.0/16"}},{Name:"Bypass",Subnets:[]string{"157.240.1.0/24"}}};r:=&c.SourceNATRules[0];r.SourceAddressLists=[]string{"Clients"};r.DestinationAddressLists=[]string{"Destinations"};r.DestinationExcludedAddressLists=[]string{"Bypass"};r.SourceStaticSubnets=[]string{};r.DestinationStaticSubnets=[]string{};return resolveAddressListMatches(c)}
func TestAddressListResolutionAndEdits(t *testing.T){
 c:=addressListFixture();if err:=validate(c);err!=nil{t.Fatal(err)}
 raw,_:=json.Marshal(c);var next Config;json.Unmarshal(raw,&next);next.AddressLists[1].Subnets=[]string{"31.13.64.0/18"};next=resolveAddressListMatches(next)
 if !same(next.SourceNATRules[0].Destinations,[]string{"31.13.64.0/18"}){t.Fatal("stale list members",next.SourceNATRules)}
 for _,text:=range []string{sourceNATNFT(c),policyNFT(c)}{if !strings.Contains(text,"ip daddr != { 157.240.1.0/24 }"){t.Fatal("missing reusable exclusion",text)}}
 if !strings.Contains(policyNFT(next),"31.13.64.0/18")||strings.Contains(policyNFT(next),"elements = { 157.240.0.0/16"){t.Fatal("policy list update failed")}
 next.AddressLists[1].Disabled=true;next=resolveAddressListMatches(next);if validate(next)==nil{t.Fatal("empty destination list became wildcard")}
 c=addressListFixture();c.AddressLists=c.AddressLists[:2];if validate(c)==nil{t.Fatal("deleted referenced exclusion list accepted")}
}
func TestSubnetExclusionsValidationAndClassification(t *testing.T){
 c:=combinedNATFixture();r:=&c.SourceNATRules[0];r.SourceExcludedSubnets=[]string{"100.100.60.1/32"};r.DestinationExcludedSubnets=[]string{"157.240.1.0/24"}
 if err:=validate(c);err!=nil{t.Fatal(err)}
 for _,text:=range []string{sourceNATNFT(c),policyNFT(c)}{for _,fragment:=range []string{"ip saddr != { 100.100.60.1/32 }","ip daddr != { 157.240.1.0/24 }"}{if !strings.Contains(text,fragment){t.Fatal("excluded match missing",text)}}}
 for _,rows:=range [][]string{{"10.0.0.1/24"},{"::/0"},{"1.1.1.0/24","1.1.1.0/24"}}{r.SourceExcludedSubnets=rows;if validate(c)==nil{t.Fatal("accepted invalid exclusions",rows)}}
}
func TestAddressListsAndExclusionsSurviveASNRefresh(t *testing.T){
 c:=addressListFixture();r:=&c.SourceNATRules[0];r.DestinationASNs=[]uint32{13335};r.DestinationASNPrefixes=[]string{"1.1.1.0/24"};r.DestinationASNResolvedAt=time.Now().UTC().Format(time.RFC3339);r.DestinationStaticSubnets=[]string{"203.0.113.0/24"};c=resolveAddressListMatches(c)
 result:=map[uint32]ASNPrefixResult{13335:{ASN:13335,Prefixes:[]string{"1.0.0.0/24"},FetchedAt:time.Now()}}
 next,changed,err:=refreshedASNConfig(c,result);if err!=nil||changed!=1{t.Fatal(changed,err)}
 if !same(next.SourceNATRules[0].DestinationAddressLists,[]string{"Destinations"})||!same(next.SourceNATRules[0].DestinationExcludedAddressLists,[]string{"Bypass"})||!strings.Contains(strings.Join(next.SourceNATRules[0].Destinations,","),"203.0.113.0/24"){t.Fatal("refresh lost references or static data")}
 _,changed,err=refreshedASNConfig(next,result);if err!=nil||changed!=0{t.Fatal("unchanged list snapshot counted as a change",changed,err)}
}

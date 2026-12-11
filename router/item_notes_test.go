package main
import("encoding/json";"strings";"testing";"time")
func TestSubnetNotesRoundTripAndNoForwardingChange(t *testing.T){
 c:=combinedNATFixture();before:=sourceNATNFT(c);raw,_:=json.Marshal(c);var next Config;if err:=json.Unmarshal(raw,&next);err!=nil{t.Fatal(err)}
 next.SourceNATRules[0].Comment="Client Facebook traffic";next.SourceNATRules[0].PrefixComments=map[string]map[string]string{"sources":{"100.100.60.0/22":"Client pool"},"destinations":{"157.240.0.0/16":"Facebook # static"}}
 if err:=validateItemNotes(next);err!=nil{t.Fatal(err)}
 if before!=sourceNATNFT(next){t.Fatal("notes altered generated firewall")};if same(c,next){t.Fatal("notes missing from configuration revision")};if !sameWithoutItemNotes(c,next){t.Fatal("metadata changed operational comparison")}
 raw,_=json.Marshal(next);var restored Config;json.Unmarshal(raw,&restored);if !same(next,restored){t.Fatal("notes lost on JSON persistence")}
 a:=Address{Interface:"eth0",CIDR:"10.0.0.1/24"};b:=a;b.Comment="renamed note";if !has([]Address{a},b){t.Fatal("note edit would remove and re-add IP")}
}
func TestSubnetNotesValidation(t *testing.T){
 c:=combinedNATFixture();r:=&c.SourceNATRules[0]
 for _,key:=range []string{"10.0.0.1/24","::/0","not a subnet"}{r.PrefixComments=map[string]map[string]string{"destinations":{key:"note"}};if validateItemNotes(c)==nil{t.Fatal("accepted invalid key",key)}}
 r.PrefixComments=nil;r.Comment=strings.Repeat("x",513);if validateItemNotes(c)==nil{t.Fatal("accepted oversized comment")}
}
func TestASNRefreshPreservesSubnetComments(t *testing.T){
 c:=combinedNATFixture();r:=&c.SourceNATRules[0];r.DestinationASNs=[]uint32{13335};r.DestinationStaticSubnets=[]string{"203.0.113.0/24"};r.Destinations=[]string{"203.0.113.0/24","1.1.1.0/24"};r.PrefixComments=map[string]map[string]string{"destinations":{"203.0.113.0/24":"Keep this static destination"}}
 next,_,err:=refreshedASNConfig(c,map[uint32]ASNPrefixResult{13335:{ASN:13335,Prefixes:[]string{"1.0.0.0/24"},FetchedAt:time.Now()}});if err!=nil{t.Fatal(err)}
 if next.SourceNATRules[0].PrefixComments["destinations"]["203.0.113.0/24"]!="Keep this static destination"{t.Fatal("refresh lost comment")}
}

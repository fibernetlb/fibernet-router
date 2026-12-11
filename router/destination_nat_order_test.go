package main
import("strings";"testing")
func TestDestinationNATTopFirstOrderAndStableTrafficIDs(t *testing.T){
 c:=destinationNATFixture();a:=c.DestinationNATRules[0];a.Name="Broad";a.AnyIngress=true;a.Ingress=nil;a.Destinations=[]string{"203.0.113.0/24"};b:=a;b.Name="Specific";b.Destinations=[]string{"203.0.113.10/32"};b.ToAddress="192.0.2.3";d:=a;d.Name="Disabled";d.Disabled=true
 c.DestinationNATRules=[]DestinationNATRule{a,b,d};before:=destinationNATNFT(c);if strings.Index(before,`comment "Broad"`)<0||strings.Index(before,`comment "Specific"`)<0||strings.Index(before,`comment "Broad"`)>strings.Index(before,`comment "Specific"`)||strings.Contains(before,`comment "Disabled"`){t.Fatal("top-first or disabled classification violated")}
 idA,idB:=destinationNATSeriesID(a),destinationNATSeriesID(b);c.DestinationNATRules=[]DestinationNATRule{d,b,a};after:=destinationNATNFT(c);if strings.Index(after,`comment "Broad"`)<0||strings.Index(after,`comment "Specific"`)<0||strings.Index(after,`comment "Specific"`)>strings.Index(after,`comment "Broad"`)||strings.Contains(after,`comment "Disabled"`){t.Fatal("reordered classification violated")}
 if destinationNATSeriesID(c.DestinationNATRules[1])!=idB||destinationNATSeriesID(c.DestinationNATRules[2])!=idA{t.Fatal("moving rows broke traffic series IDs")}
 if !strings.Contains(after,destinationNATLabelSet(b))||!strings.Contains(after,destinationNATLabelSet(a)){t.Fatal("new action ownership missing")}
}

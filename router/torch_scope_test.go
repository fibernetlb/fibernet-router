package main
import("fmt";"testing")
func scopeRequest(t *testing.T,c Config,kind,name,iface string)torchRequest{t.Helper();r:=mikroRequest(t,torchRequest{Interface:iface,Protocol:"udp",Scope:&torchScopeRequest{kind,name}});var err error;r,err=resolveTorchScope(c,r);if err!=nil{t.Fatal(err)};return r}
func TestTorchScopeBidirectionalAndExclusions(t *testing.T){
 c:=Config{AddressLists:[]AddressList{{Name:"Clients",Subnets:[]string{"192.0.2.0/24"}}},SourceNATRules:[]SourceNATRule{{Name:"Selected NAT",Ingress:"probe0",Sources:[]string{"192.0.2.0/24"},Destinations:[]string{"198.51.100.0/24"},ASNMatch:ASNMatch{SourceAddressLists:[]string{"Clients"},SourceExcludedSubnets:[]string{"192.0.2.2/32"},DestinationExcludedSubnets:[]string{"198.51.100.2/32"}}}}}
 r:=scopeRequest(t,c,"source-nat","Selected NAT","probe0")
 good:=udpFrame(19002,false);badSrc:=append([]byte(nil),good...);badSrc[14+15]=2;badDst:=append([]byte(nil),good...);badDst[14+19]=2
 for _,direction:=range []string{"in","out"}{frames:=[][]byte{good,badSrc,badDst};if direction=="out"{for i:=range frames{frames[i]=reverseTorchFrame(frames[i])}};got,err:=readTorchMikroTikCapture(mikroPCAP(frames...),r,direction);if err!=nil||got.matched!=1||got.bytes!=1500{t.Fatal("scope totals did not include only matching packet",direction,got,err)}}
 if _,err:=resolveTorchScope(c,torchRequest{MikroTik:true,Interface:"wan0",Scope:r.Scope});err==nil{t.Fatal("NAT scope accepted wrong interface")}
}
func TestTorchScopeAnySourceAndLargeDestinations(t *testing.T){
 c:=anySourceFixture();r:=scopeRequest(t,c,"source-nat",c.SourceNATRules[0].Name,"lan0")
 packet:=func(src,dst string)torchPacket{return torchPacket{macProtocol:"ip",key:flowKey{source:src,destination:dst,protocol:17}}}
 if !r.scopeFilter.matches(packet("100.108.184.3","157.240.2.1")){t.Fatal("private client missing")}
 for _,src:=range []string{"95.214.212.1","95.214.213.1","91.240.83.186","111.1.1.30"}{if r.scopeFilter.matches(packet(src,"157.240.2.1")){t.Fatal("excluded source included",src)}}
 c.SourceNATRules[0].Destinations=nil;for i:=0;i<200;i++{c.SourceNATRules[0].Destinations=append(c.SourceNATRules[0].Destinations,fmt.Sprintf("198.18.%d.0/24",i))};c.SourceNATRules[0].DestinationAddressLists=nil
 r=scopeRequest(t,c,"source-nat",c.SourceNATRules[0].Name,"lan0");if !r.scopeFilter.matches(packet("100.108.184.3","198.18.199.1")){t.Fatal("large ASN/list scope truncated")};if r.scopeFilter.matches(packet("100.108.184.3","198.19.0.1")){t.Fatal("unmatched destination included")}
}
func TestTorchAddressListAndOtherScopes(t *testing.T){
 c:=Config{AddressLists:[]AddressList{{Name:"Peers",Subnets:[]string{"192.0.2.0/24"}}},VRFClients:[]VRFClientPolicy{{Name:"Clients",Ingress:"probe0",Sources:[]string{"192.0.2.0/24"}}},PolicyRules:[]PolicyRule{{Name:"Policy",Ingress:"probe0",Sources:[]string{"192.0.2.0/24"},Destinations:[]string{"198.51.100.0/24"}}}}
 for _,scope:=range []torchScopeRequest{{"address-list","Peers"},{"vrf-client","Clients"},{"policy","Policy"}}{r:=scopeRequest(t,c,scope.Kind,scope.Name,"probe0");p,_:=torchPacketDetails(udpFrame(19002,false));if !r.scopeFilter.matches(p){t.Fatal("scope failed",scope)};p.macProtocol="arp";if r.scopeFilter.matches(p){t.Fatal("IPv4 scope included ARP")}}
 for _,scope:=range []torchScopeRequest{{"address-list","Missing"},{"invalid","Peers"}}{if _,err:=resolveTorchScope(c,torchRequest{MikroTik:true,Interface:"probe0",Scope:&scope});err==nil{t.Fatal("invalid scope accepted")}}
}

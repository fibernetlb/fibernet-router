package main
import("strings";"testing")
func TestDefaultQoSHasNoOptimizerTracking(t *testing.T){
 p:=defaultSmartQoS();p.Enabled=true;if len(p.WireOSReturns)!=0{t.Fatal("optimizer legs remain in new profiles")}
 if out:=smartNFT(p,"",false);strings.Contains(out,"wireos")||strings.Contains(out,"0x504252"){t.Fatal("single profile tracks removed optimizer",out)}
 second:=p;second.ProfileID=1;second.Provider="eth1";second.Client="eth2"
 if out:=smartMultiNFT([]SmartQoSConfig{p,second},map[string]string{},false);strings.Contains(out,"wireos")||strings.Contains(out,"0x504252"){t.Fatal("multi profile tracks removed optimizer",out)}
 old:=defaultQoS();old.Enabled=true;if len(old.WireOSReturns)!=0{t.Fatal("legacy default still uses optimizer")}
 if out:=qosNFT(old,false);strings.Contains(out,"wireos")||strings.Contains(out,"0x504252"){t.Fatal("legacy default tracks optimizer",out)}
}

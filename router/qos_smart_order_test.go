package main
import("strings";"testing")
func TestSmartQoSRowOrderOverridesQueuePriority(t *testing.T){
 p:=smartFixture();p.Rules[0].Priority=5;p.Rules[1].Priority=0
 legacy:=smartClassifyRules(p);if strings.Index(legacy,`comment "ICMP"`)>strings.Index(legacy,`comment "Priority subnet"`){t.Fatal("legacy profile changed behavior")}
 p.RuleOrderByPosition=true;text:=smartClassifyRules(p)
 if strings.Index(text,`comment "Priority subnet"`)>strings.Index(text,`comment "ICMP"`){t.Fatal("lower row overcame first row",text)}
 if !strings.Contains(text,`0x78010006 return comment "Priority subnet"`){t.Fatal("match ordering changed queue priority",text)}
 p.Rules[0],p.Rules[1]=p.Rules[1],p.Rules[0];text=smartClassifyRules(p)
 if strings.Index(text,`comment "ICMP"`)>strings.Index(text,`comment "Priority subnet"`){t.Fatal("moving row did not change precedence",text)}
 p.Rules[0].Disabled=true;text=smartClassifyRules(p);if strings.Contains(text,`comment "ICMP"`){t.Fatal("disabled rule participates",text)}
 p.ProfileID=2;text=smartMultiNFT([]SmartQoSConfig{p},map[string]string{},false);if !strings.Contains(text,`0x78210006 return comment "Priority subnet"`){t.Fatal("additional profile lost matching order/priority",text)}
}

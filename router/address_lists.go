package main
import("errors";"fmt";"strings")
type AddressList struct{ItemNotes;Name string `json:"name"`;Subnets []string `json:"subnets"`;Disabled bool `json:"disabled,omitempty"`}
func addressListSubnets(c Config,names []string)[]string{rows:=[]string{};for _,name:=range names{for _,list:=range c.AddressLists{if list.Name==name&&!list.Disabled{rows=append(rows,list.Subnets...)}}};return rows}
func mergeAddressSubnets(a,b []string)[]string{raw:=append(append([]string{},a...),b...);out,err:=mergedASNSubnets(nil,raw);if err!=nil{return raw};return out}
func resolvedMatchExclusions(c Config,m ASNMatch)ASNMatch{m.SourceExcludedSubnets=mergeAddressSubnets(m.SourceExcludedSubnets,addressListSubnets(c,m.SourceExcludedAddressLists));m.DestinationExcludedSubnets=mergeAddressSubnets(m.DestinationExcludedSubnets,addressListSubnets(c,m.DestinationExcludedAddressLists));return m}
func resolveAddressListMatches(c Config)Config{
 c.DestinationNATRules=append([]DestinationNATRule(nil),c.DestinationNATRules...)
 for i:=range c.DestinationNATRules{r:=&c.DestinationNATRules[i];if len(r.SourceAddressLists)>0{r.Sources=mergeAddressSubnets(r.SourceStaticSubnets,addressListSubnets(c,r.SourceAddressLists))};if len(r.DestinationAddressLists)>0{r.Destinations=mergeAddressSubnets(r.DestinationStaticSubnets,addressListSubnets(c,r.DestinationAddressLists))}}
 c.SourceNATRules=append([]SourceNATRule(nil),c.SourceNATRules...);c.PolicyRules=append([]PolicyRule(nil),c.PolicyRules...)
 for i:=range c.SourceNATRules{r:=&c.SourceNATRules[i];if len(r.SourceAddressLists)>0{r.Sources=mergeAddressSubnets(mergeAddressSubnets(r.SourceStaticSubnets,r.SourceASNPrefixes),addressListSubnets(c,r.SourceAddressLists));r.Source=""};if len(r.DestinationAddressLists)>0{r.Destinations=mergeAddressSubnets(mergeAddressSubnets(r.DestinationStaticSubnets,r.DestinationASNPrefixes),addressListSubnets(c,r.DestinationAddressLists))}}
 for i:=range c.PolicyRules{r:=&c.PolicyRules[i];if len(r.SourceAddressLists)>0{r.Sources=mergeAddressSubnets(mergeAddressSubnets(r.SourceStaticSubnets,r.SourceASNPrefixes),addressListSubnets(c,r.SourceAddressLists));r.Source=""};if len(r.DestinationAddressLists)>0{r.Destinations=mergeAddressSubnets(mergeAddressSubnets(r.DestinationStaticSubnets,r.DestinationASNPrefixes),addressListSubnets(c,r.DestinationAddressLists))}}
 return c
}
func validateAddressLists(c Config)error{
 if len(c.AddressLists)>128{return errors.New("at most 128 address lists")};names:=map[string]bool{}
 for _,list:=range c.AddressLists{if !validVLANLabel(list.Name)||strings.TrimSpace(list.Name)!=list.Name||list.Name==""||names[list.Name]{return errors.New("address lists need unique names of at most 64 characters")};names[list.Name]=true;if len(list.Subnets)<1||len(list.Subnets)>8192{return errors.New("address lists require 1–8192 IPv4 subnets")};if err:=validateSubnetExclusions(ASNMatch{SourceExcludedSubnets:list.Subnets});err!=nil{return err}}
 check:=func(m ASNMatch)error{for _,refs:=range [][]string{m.SourceAddressLists,m.DestinationAddressLists,m.SourceExcludedAddressLists,m.DestinationExcludedAddressLists}{if len(refs)>16{return errors.New("select at most 16 address lists per field")};seen:=map[string]bool{};for _,name:=range refs{if !names[name]||seen[name]{return fmt.Errorf("missing or duplicate address list %q; remove references before deleting or renaming",name)};seen[name]=true}};return validateSubnetExclusions(resolvedMatchExclusions(c,m))}
 for _,r:=range c.DestinationNATRules{if err:=check(r.ASNMatch);err!=nil{return err}}
 for _,r:=range c.SourceNATRules{if err:=check(r.ASNMatch);err!=nil{return err};if len(r.DestinationAddressLists)>0&&len(r.Destinations)==0{return errors.New("selected destination lists are empty or disabled; cannot turn the rule into an all-destination match")}}
 for _,r:=range c.PolicyRules{if err:=check(r.ASNMatch);err!=nil{return err}}
 return nil
}

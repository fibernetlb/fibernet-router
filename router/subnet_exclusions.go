package main
import("errors";"net/netip";"strings")
func validateSubnetExclusions(m ASNMatch)error{
 for _,rows:=range [][]string{m.SourceExcludedSubnets,m.DestinationExcludedSubnets}{
  if len(rows)>8192{return errors.New("at most 8,192 excluded subnets per side")};seen:=map[string]bool{}
  for _,s:=range rows{p,err:=netip.ParsePrefix(s);if err!=nil||!p.Addr().Is4()||p!=p.Masked()||seen[s]{return errors.New("excluded subnets must be unique canonical IPv4 CIDRs")};seen[s]=true}
 };return nil
}
// Negative matches skip this rule, allowing later rules and ordinary routing.
func subnetExclusionsNFT(m ASNMatch)string{
 out:="";if len(m.SourceExcludedSubnets)>0{out+=" ip saddr != { "+strings.Join(m.SourceExcludedSubnets,", ")+" }"};if len(m.DestinationExcludedSubnets)>0{out+=" ip daddr != { "+strings.Join(m.DestinationExcludedSubnets,", ")+" }"};return out
}

func anySource(rows []string)bool{for _,row:=range rows{if row=="0.0.0.0/0"{return true}};return false}
func protectAnySource(m ASNMatch,sources []string)ASNMatch{if anySource(sources)&&len(m.SourceExcludedSubnets)>0{rows:=append([]string{},m.SourceExcludedSubnets...);for _,ip:=range protectedIPs{rows=append(rows,ip+"/32")};m.SourceExcludedSubnets=mergeAddressSubnets(rows,nil)};return m}
func hasSourceExclusions(c Config,m ASNMatch)bool{return len(resolvedMatchExclusions(c,m).SourceExcludedSubnets)>0}

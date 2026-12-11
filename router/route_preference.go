package main

import("encoding/json";"errors";"fmt")

// Both native policy marks (4e44) and combined provider marks (4e45) use
// this namespace. WireOS transport marks (504252xx) deliberately do not match.
const specificRoutePriority=840
func specificRouteCommand(verb string)Command{return cmd("ip","-4","rule",verb,"priority","840","fwmark","0x4e440000/0xfffe0000","lookup","main","suppress_prefixlength","0","protocol","248")}
func matchesSpecificRouteRule(row map[string]any)bool {
 if jsonNumber(row["priority"])!=840||jsonNumber(row["fwmark"])!=0x4e440000||jsonNumber(row["fwmask"])!=0xfffe0000||jsonNumber(row["protocol"])!=248{return false}
 table:=fmt.Sprint(row["table"]);if table!="main"&&table!="254"{return false}
 if _,short:=row["suppress_prefixlen"];!short{if _,long:=row["suppress_prefixlength"];!long{return false}}
 for key,value:=range row{switch key{case "priority","fwmark","fwmask","protocol","table":case "suppress_prefixlen","suppress_prefixlength":if jsonNumber(value)!=0{return false};case "src":if value!="all"&&value!="0.0.0.0/0"{return false};default:return false}}
 return true
}
func(e *Engine)ownsSpecificRouteRule(row map[string]any)bool {
 owner:=e.Current;if e.restorePolicyOwner!=nil {owner=*e.restorePolicyOwner}
 return owner.PreferMainSpecificRoutes&&matchesSpecificRouteRule(row)
}
func(e *Engine)specificRouteSteps(c Config)([]Step,error){
 owned:=e.Current.PreferMainSpecificRoutes||(e.restorePolicyOwner!=nil&&e.restorePolicyOwner.PreferMainSpecificRoutes)
 if !owned&&!c.PreferMainSpecificRoutes{return nil,nil}
 raw,err:=e.Run(cmd("ip","-j","-4","rule","show"));if err!=nil{return nil,err};var rows []map[string]any;if err=json.Unmarshal([]byte(raw),&rows);err!=nil{return nil,err}
 found:=false
 for _,row:=range rows{if jsonNumber(row["priority"])!=840{continue};if !matchesSpecificRouteRule(row)||!owned||found{return nil,errors.New("routing priority 840 is already in use; refusing to replace an unowned rule")};found=true}
 if found==c.PreferMainSpecificRoutes{return nil,nil}
 if c.PreferMainSpecificRoutes{return []Step{{"Prefer specific main-table routes before provider and policy routing",specificRouteCommand("add"),specificRouteCommand("del")}},nil}
 return []Step{{"Restore policy routing before specific main-table routes",specificRouteCommand("del"),specificRouteCommand("add")}},nil
}

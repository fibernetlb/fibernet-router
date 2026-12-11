package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "net/netip"
 "os/exec"
 "strings"
 "time"
)

type QUICLearning struct{
 ItemNotes
Interfaces []string `json:"interfaces"`;TTLSeconds int `json:"ttlSeconds"`;Exclusions []string `json:"exclusions"`}
func validateQUICLearning(c Config)error{
 q:=c.QUICLearning;if q==nil{return nil}
 if len(q.Interfaces)<1||len(q.Interfaces)>16||q.TTLSeconds<300||q.TTLSeconds>86400||len(q.Exclusions)>256 {return errors.New("automatic list requires 1-16 client interfaces, expiry 300-86400 seconds and at most 256 exclusions")}
 seen:=map[string]bool{};for _,n:=range q.Interfaces {if !validIface(n)||seen[n] {return errors.New("choose distinct valid client interfaces for automatic observation")};seen[n]=true}
 for _,p:=range q.Exclusions {v,e:=netip.ParsePrefix(p);if e!=nil||!v.Addr().Is4()||v!=v.Masked() {return errors.New("automatic-list exclusions must be canonical IPv4 prefixes")}}
 if c.NAT.FlowOffload {return errors.New("disable software flow offload before automatic observation")};return nil
}
func quicSets(c Config)string{
 q:=c.QUICLearning;if q==nil{return ""};var b strings.Builder
 for _,name:=range []string{"quic_udp","quic_tcp","quic_learned"} {fmt.Fprintf(&b," set %s { type ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout %ds; gc-interval 60s; size 4096; }\n",name,q.TTLSeconds)}
 for _,name:=range []string{"quic_syn","quic_synack"} {fmt.Fprintf(&b," set %s { type ipv4_addr . ipv4_addr . inet_service; flags dynamic,timeout; timeout 30s; size 8192; }\n",name)}
 b.WriteString(" set quic_excluded { type ipv4_addr; flags interval; auto-merge;");if len(q.Exclusions)>0 {b.WriteString(" elements = { "+strings.Join(q.Exclusions,", ")+" };")};b.WriteString(" }\n");return b.String()
}
func quicObserver(c Config)string{
 if c.QUICLearning==nil{return ""};names:=[]string{};for _,n:=range c.QUICLearning.Interfaces {names=append(names,fmt.Sprintf("%q",n))};client:="iifname { "+strings.Join(names,", ")+" } "
 return " chain observe_quic { type filter hook forward priority -30; policy accept;\n"+
 "  meta nfproto != ipv4 return\n  meta l4proto != { tcp, udp } return\n  th sport 443 goto observe_443\n  th dport 443 goto observe_443\n  return\n }\n chain observe_443 {\n  ip daddr @quic_excluded return\n"+
 "  "+client+"ip saddr . ip daddr @quic_learned return\n"+
 "  "+client+"udp dport 443 ip saddr . ip daddr != @quic_udp update @quic_udp { ip saddr . ip daddr }\n"+
 "  "+client+"tcp dport 443 tcp flags & (syn|ack|rst) == syn update @quic_syn { ip saddr . ip daddr . tcp sport }\n"+
 "  tcp sport 443 tcp flags & (syn|ack|rst) == (syn|ack) ip daddr . ip saddr . tcp dport @quic_syn update @quic_synack { ip daddr . ip saddr . tcp dport }\n"+
 "  "+client+"tcp dport 443 tcp flags & (syn|ack|rst) == ack ip saddr . ip daddr . tcp sport @quic_synack ip saddr . ip daddr != @quic_tcp update @quic_tcp { ip saddr . ip daddr }\n"+
 "  "+client+"meta l4proto { tcp, udp } th dport 443 ip saddr . ip daddr @quic_udp ip saddr . ip daddr @quic_tcp ip saddr . ip daddr != @quic_learned update @quic_learned { ip saddr . ip daddr }\n }\n"
}
func(s *Server)quicListAPI(w http.ResponseWriter,r *http.Request)bool{
 if r.URL.Path!="/api/firewall/automatic-list" {return false};if r.Method!="GET" {fail(w,405,errors.New("use GET"));return true}
 ctx,cancel:=context.WithTimeout(r.Context(),3*time.Second);defer cancel();p:=exec.CommandContext(ctx,"nft","-j","list","set","inet",guardTableName,"quic_learned");out,err:=p.Output()
 if err!=nil {reply(w,map[string]any{"available":false,"elements":[]any{},"evidence":"Observed UDP 443 and a completed TCP handshake; application fallback unverified"});return true}
 var data map[string]any;if json.Unmarshal(out,&data)!=nil {fail(w,503,errors.New("automatic list cannot be read"));return true}
 rows:=[]map[string]any{}
 if entries,ok:=data["nftables"].([]any);ok {for _,entry:=range entries {item,_:=entry.(map[string]any);set,_:=item["set"].(map[string]any);elements,_:=set["elem"].([]any);for _,raw:=range elements {value,_:=raw.(map[string]any);if wrapped,ok:=value["elem"].(map[string]any);ok {value=wrapped};actual:=value;if v,ok:=value["val"].(map[string]any);ok {actual=v};pair,_:=actual["concat"].([]any);if len(pair)==2 {rows=append(rows,map[string]any{"client":pair[0],"destination":pair[1],"expires":value["expires"]})}}}}
 reply(w,map[string]any{"available":true,"elements":rows,"evidence":"UDP 443 and TCP handshake packets observed; application fallback unverified"});return true
}

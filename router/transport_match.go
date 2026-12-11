package main

import("errors";"fmt";"sort";"strings")

type TransportMatch struct {
 Protocol string `json:"protocol,omitempty"`
 SourcePorts string `json:"sourcePorts,omitempty"`
 DestinationPorts string `json:"destinationPorts,omitempty"`
}
func transportProtocol(text string)(string,error){
 if len(text)>128{return "",errors.New("protocol list is too long")}
 p:=strings.ToLower(strings.TrimSpace(text));if p==""||p=="any"||p=="all" {return "",nil}
 rows:=strings.FieldsFunc(p,func(r rune)bool{return r==','||r==';'||r==' '||r=='\t'||r=='\n'});if len(rows)==0{return "",errors.New("choose at least one protocol")};seen:=map[string]bool{}
 for _,row:=range rows {switch row {case "tcp","udp","sctp","icmp","gre","esp","ah","igmp","ospf":seen[row]=true;default:return "",errors.New("choose TCP, UDP, SCTP, ICMP, GRE, ESP, AH, IGMP or OSPF")}}
 rows=nil;for row:=range seen {rows=append(rows,row)};sort.Strings(rows);return strings.Join(rows,","),nil
}
func transportHasPorts(p string)bool {if p==""{return false};for _,v:=range strings.Split(p,","){if v!="tcp"&&v!="udp"&&v!="sctp"{return false}};return true}
func transportPorts(text string)([]torchPortRange,error){
 if len(text)>512 {return nil,errors.New("port list is too long")}
 rows,err:=torchPortRanges(strings.TrimSpace(text));if err!=nil {return nil,err}
 sort.Slice(rows,func(i,j int)bool {if rows[i].first==rows[j].first {return rows[i].last<rows[j].last};return rows[i].first<rows[j].first})
 merged:=[]torchPortRange{};for _,row:=range rows {if len(merged)>0&&int(row.first)<=int(merged[len(merged)-1].last)+1 {if row.last>merged[len(merged)-1].last {merged[len(merged)-1].last=row.last}} else {merged=append(merged,row)}};return merged,nil
}
func validateTransportMatch(m TransportMatch)error {
 p,err:=transportProtocol(m.Protocol);if err!=nil {return err};src,err:=transportPorts(m.SourcePorts);if err!=nil {return fmt.Errorf("source ports: %w",err)};dst,err:=transportPorts(m.DestinationPorts);if err!=nil {return fmt.Errorf("destination ports: %w",err)}
 if (len(src)>0||len(dst)>0)&&!transportHasPorts(p) {return errors.New("source/destination ports require TCP, UDP or SCTP")};return nil
}
func transportPortsText(rows []torchPortRange)string {values:=[]string{};for _,r:=range rows {v:=fmt.Sprint(r.first);if r.first!=r.last {v+=fmt.Sprintf("-%d",r.last)};values=append(values,v)};return strings.Join(values,", ")}
func transportNFT(m TransportMatch,reverse bool)string {
 p,_:=transportProtocol(m.Protocol);if p=="" {return ""};selector:=p;if strings.Contains(p,","){selector="{ "+strings.ReplaceAll(p,",",", ")+" }"};result:=" meta l4proto "+selector;header:=p;if strings.Contains(p,","){header="th"}
 src,_:=transportPorts(m.SourcePorts);dst,_:=transportPorts(m.DestinationPorts);if reverse {src,dst=dst,src}
 if len(src)>0 {result+=" "+header+" sport { "+transportPortsText(src)+" }"};if len(dst)>0 {result+=" "+header+" dport { "+transportPortsText(dst)+" }"};return result
}
func sameTransportMatch(a,b TransportMatch)bool {ap,_:=transportProtocol(a.Protocol);bp,_:=transportProtocol(b.Protocol);as,_:=transportPorts(a.SourcePorts);bs,_:=transportPorts(b.SourcePorts);ad,_:=transportPorts(a.DestinationPorts);bd,_:=transportPorts(b.DestinationPorts);return ap==bp&&same(as,bs)&&same(ad,bd)}

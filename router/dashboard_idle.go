package main
import("strings";"strconv";"time")

// History needs counters and interface identity, not dashboard inventory or processes.
func historyInterfaces(text string,index func(string)int)[]InterfaceMetric{
 rows:=[]InterfaceMetric{}
 for _,line:=range strings.Split(text,"\n"){
  colon:=strings.LastIndex(line,":");if colon<0{continue};name:=strings.TrimSpace(line[:colon]);if !ifacePattern.MatchString(name){continue}
  values:=strings.Fields(line[colon+1:]);if len(values)!=16{continue}
  rx,err:=strconv.ParseUint(values[0],10,64);if err!=nil{continue};tx,err:=strconv.ParseUint(values[8],10,64);if err!=nil{continue}
  id:=index(name);if id<=0{continue};rows=append(rows,InterfaceMetric{Name:name,Index:id,RxBytes:rx,TxBytes:tx})
 }
 return rows
}
func collectHistoryMetrics(now time.Time)Metrics{
 return Metrics{At:now,Interfaces:historyInterfaces(read("/proc/net/dev"),func(name string)int{return int(number("/sys/class/net/"+name+"/ifindex"))})}
}

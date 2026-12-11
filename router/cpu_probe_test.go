package main
import("testing";"syscall";"time";"encoding/json";"fmt")
func TestReadOnlySamplerCost(t *testing.T){
 var previous Metrics;var pc CPU;resources:=newResourceSampler();sampleAt:=time.Now();collectOnce:=func(){previous,pc=collect(previous,pc)};collectOnce();resources.sample(time.Now())
 usage:=func(who int)float64{var r syscall.Rusage;syscall.Getrusage(who,&r);return float64(r.Utime.Sec+r.Stime.Sec)+float64(r.Utime.Usec+r.Stime.Usec)/1e6}
 report:=map[string]any{}
 for name,action:=range map[string]func(){"interfaceAndHostMetrics":collectOnce,"processAndCoreMetrics":func(){sampleAt=sampleAt.Add(2*time.Second);resources.sample(sampleAt)},"networkSnapshotCommands":func(){for _,args:=range [][]string{{"ip","-j","-4","addr","show"},{"ip","-j","-4","route","show","exact","0.0.0.0/0"},{"ip","-j","-d","link","show"}}{execute(cmd(args...))}}}{
  wall:=time.Now();self,children:=usage(syscall.RUSAGE_SELF),usage(syscall.RUSAGE_CHILDREN);for i:=0;i<20;i++{action()};report[name]=map[string]float64{"selfCPUmsPerSample":(usage(syscall.RUSAGE_SELF)-self)*1000/20,"childrenCPUmsPerSample":(usage(syscall.RUSAGE_CHILDREN)-children)*1000/20,"wallMSPerSample":float64(time.Since(wall).Microseconds())/1000/20}
 };out,_:=json.Marshal(report);fmt.Println(string(out))
}

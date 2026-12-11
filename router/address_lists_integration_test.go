package main
import("encoding/json";"strings";"testing")
func TestKernelSubnetExclusions(t *testing.T){
 kernelEngine(t)
 mustRun(t,cmd("ip","addr","add","100.100.60.1/24","dev","eth0"));mustRun(t,cmd("ip","addr","add","100.100.60.2/24","dev","eth0"));mustRun(t,cmd("ip","route","add","157.240.0.0/16","dev","eth0"))
 c:=addressListFixture();c.SourceNATRules[0].Egress=[]string{"eth0"};c.SourceNATRules[0].SourceExcludedSubnets=[]string{"100.100.60.2/32"}
 // Keep the generated policy predicates; adapt its hook/interface to locally
 // generated test packets in this fresh namespace only.
 policy:=strings.Replace(policyNFT(c),"hook prerouting","hook output",1);policy=strings.ReplaceAll(policy,`iifname "lan0"`,`oifname "eth0"`)
 nat:=strings.ReplaceAll(sourceNATNFT(c),`iifname "lan0"`,`oifname "eth0"`)
 mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:policy+nat})
 script:=`import socket
for src,dst in [('100.100.60.1','157.240.2.1'),('100.100.60.1','157.240.1.1'),('100.100.60.2','157.240.2.2'),('100.100.60.2','157.240.1.2')]:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((src,0));s.sendto(b'test',(dst,443));s.close()
`
 mustRun(t,Command{Args:[]string{"python3","-c",script}})
 for _,target:=range [][]string{{"inet",policyTableName,"select_table"},{"ip",sourceNATTable,"postrouting"}}{
  raw:=mustRun(t,cmd("nft","-j","list","chain",target[0],target[1],target[2]));var doc struct{NFT []struct{Rule *struct{Expr []struct{Counter *struct{Packets int} `json:"counter"`} `json:"expr"`} `json:"rule"`} `json:"nftables"`};if err:=json.Unmarshal([]byte(raw),&doc);err!=nil{t.Fatal(err)};count:=0;for _,row:=range doc.NFT{if row.Rule!=nil{for _,e:=range row.Rule.Expr{if e.Counter!=nil{count+=e.Counter.Packets}}}};if count!=1{t.Fatal("only unexcluded packet should match",target,count,raw)}
 }
}

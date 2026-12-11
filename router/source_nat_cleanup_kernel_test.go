package main
import("testing";"context";"time";"fmt")

func TestKernelNATCleanupExactIdentityAndPacketMappings(t *testing.T){
 kernelEngine(t)
 for _,p:=range [][2]string{{"client","192.0.2.1/24"},{"server","198.51.100.1/24"}}{n:=p[0];mustRun(t,cmd("ip","link","add",n,"type","veth","peer","name",n+"-peer"));for _,v:=range []string{n,n+"-peer"}{mustRun(t,cmd("ip","link","set",v,"up"));mustRun(t,cmd("sysctl","-w","net.ipv4.conf."+v+".rp_filter=0"))};mustRun(t,cmd("ip","addr","add",p[1],"dev",n))}
 mustRun(t,cmd("sysctl","-w","net.ipv4.conf.all.rp_filter=0"));mustRun(t,cmd("sysctl","-w","net.ipv4.ip_forward=1"))
 old:=Config{SourceNATRules:[]SourceNATRule{{Name:"fallback",Sources:[]string{"192.0.2.0/24"},PublicIP:"203.0.113.1",Ingress:"client",Egress:[]string{"server"}}}}
 mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:sourceNATNFT(old)})
 send:=func(phase string){t.Helper();mustRun(t,Command{Args:[]string{"python3","-c",natCleanupPacketScript,phase}})}
 send("old")
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 sock,err:=openNATConntrack(ctx);if err!=nil{t.Fatal(err)};defer sock.close()
 flows,err:=sock.dump();if err!=nil||len(flows)!=5{t.Fatal("initial mappings",len(flows),err)}
 wrong:=flows[0];wrong.ID=append([]byte{},wrong.ID...);wrong.ID[0]^=128
 if deleted,err:=sock.remove(wrong);err!=nil||deleted{t.Fatal("connection ID guard failed",deleted,err)}
 flows,err=sock.dump();if err!=nil||len(flows)!=5{t.Fatal("wrong-ID delete changed mappings",len(flows),err)}
 next:=old;specific:=old.SourceNATRules[0];specific.Name="new provider";specific.Sources=[]string{"192.0.2.2/32"};specific.Destinations=[]string{"198.51.100.2/32"};specific.PublicIP="203.0.113.2";next.SourceNATRules=append([]SourceNATRule{specific},old.SourceNATRules...)
 mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:"delete table ip "+sourceNATTable+"\n"+sourceNATNFT(next)})
 send("new")
 report,err:=cleanupSourceNAT(ctx,old,next);if err!=nil||report.Reset!=3||report.Ambiguous!=0{t.Fatal("cleanup result",report,err)}
 flows,err=sock.dump();if err!=nil||len(flows)!=3{t.Fatal("surviving mappings",len(flows),err)}
 for _,f:=range flows {if f.Source==natFlow("192.0.2.2","198.51.100.2","203.0.113.2").Source&&f.Destination==natFlow("192.0.2.2","198.51.100.2","203.0.113.2").Destination&&f.Public!=natFlow("192.0.2.2","198.51.100.2","203.0.113.2").Public{t.Fatal("stale target survived")}}
 send("old")
 flows,err=sock.dump();if err!=nil||len(flows)!=6{t.Fatal("recreated flows",len(flows),err)}
 newPublic:=natFlow("192.0.2.2","198.51.100.2","203.0.113.2").Public
 for _,f:=range flows {if f.Source==natFlow("192.0.2.2","198.51.100.2","203.0.113.2").Source&&f.Destination==natFlow("192.0.2.2","198.51.100.2","203.0.113.2").Destination&&f.Public!=newPublic{t.Fatal("recreated flow used wrong public IP")}}
 again,err:=cleanupSourceNAT(ctx,old,next);if err!=nil||again.Reset!=0{t.Fatal("already-current bindings reset",again,err)}
 fmt.Println("PASS: TCP/UDP/ICMP stale bindings reset, fresh/unrelated bindings preserved, wrong ID rejected, new public IP used")
}
const natCleanupPacketScript=`import socket,struct,pathlib,subprocess,time,sys
P=pathlib.Path
for ip in ['198.51.100.2','198.51.100.3']:
 mac=(P('/sys/class/net/server-peer/address')).read_text().strip()
 subprocess.check_call(['ip','neigh','replace',ip,'lladdr',mac,'nud','permanent','dev','server'],stdout=subprocess.DEVNULL)
def check(raw):
 if len(raw)%2:raw+=b'\0'
 n=sum(struct.unpack('!%dH'%(len(raw)//2),raw))
 while n>>16:n=(n&65535)+(n>>16)
 return (~n)&65535
def send(src,dst,proto,port):
 a=socket.inet_aton(src);b=socket.inet_aton(dst)
 if proto==6:
  body=struct.pack('!HHLLBBHHH',port,443,1,0,80,2,65535,0,0);body=body[:16]+struct.pack('!H',check(a+b+struct.pack('!BBH',0,6,len(body))+body))+body[18:]
 elif proto==17:body=struct.pack('!HHHH',port,443,8,0)
 else:
  body=struct.pack('!BBHHH',8,0,0,port,1);body=body[:2]+struct.pack('!H',check(body))+body[4:]
 ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(body),1,0,64,proto,0,a,b);ip=ip[:10]+struct.pack('!H',check(ip))+ip[12:]
 dstmac=bytes.fromhex(P('/sys/class/net/client/address').read_text().strip().replace(':',''));srcmac=bytes.fromhex(P('/sys/class/net/client-peer/address').read_text().strip().replace(':',''))
 with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as s:s.bind(('client-peer',0));s.send(dstmac+srcmac+b'\x08\x00'+ip+body)
 time.sleep(.03)
if sys.argv[1]=='old':
 send('192.0.2.2','198.51.100.2',6,41000);send('192.0.2.2','198.51.100.2',17,41001);send('192.0.2.2','198.51.100.2',1,41003);send('192.0.2.2','198.51.100.3',17,41004);send('192.0.2.3','198.51.100.2',17,41005)
else:send('192.0.2.2','198.51.100.2',17,41002)
`

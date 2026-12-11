package main
import("testing";"fmt")
func TestKernelQUICPortGateKeepsHandshakeLearning(t *testing.T){
 kernelEngine(t)
 for _,pair:=range [][2]string{{"client","192.0.2.1/24"},{"server","198.51.100.1/24"}}{
  name:=pair[0];mustRun(t,cmd("ip","link","add",name,"type","veth","peer","name",name+"-peer"));mustRun(t,cmd("ip","link","set",name,"up"));mustRun(t,cmd("ip","link","set",name+"-peer","up"));mustRun(t,cmd("ip","addr","add",pair[1],"dev",name));mustRun(t,cmd("sysctl","-w","net.ipv4.conf."+name+".rp_filter=0"));mustRun(t,cmd("sysctl","-w","net.ipv4.conf."+name+"-peer.forwarding=0"))
 }
 mustRun(t,cmd("sysctl","-w","net.ipv4.conf.all.rp_filter=0"));mustRun(t,cmd("sysctl","-w","net.ipv4.ip_forward=1"))
 c:=Config{QUICLearning:&QUICLearning{Interfaces:[]string{"client"},TTLSeconds:3600,Exclusions:[]string{"198.51.100.128/25"}}}
 mustRun(t,Command{Args:[]string{"nft","-f","-"},Input:guardNFT(c)})
 script:=`import socket,struct,pathlib,subprocess,json,time
P=pathlib.Path
for iface,ips in [('client',['192.0.2.2']),('server',['198.51.100.2','198.51.100.129'])]:
 mac=(P('/sys/class/net')/(iface+'-peer')/'address').read_text().strip()
 for ip in ips:subprocess.check_call(['ip','neigh','replace',ip,'lladdr',mac,'nud','permanent','dev',iface],stdout=subprocess.DEVNULL)
def check(raw):
 if len(raw)%2:raw+=b'\0'
 total=sum(struct.unpack('!%dH'%(len(raw)//2),raw))
 while total>>16:total=(total&65535)+(total>>16)
 return (~total)&65535
def send(iface,src,dst,sport,dport,proto=6,flags=2):
 a=socket.inet_aton(src);b=socket.inet_aton(dst)
 if proto==6:
  body=struct.pack('!HHLLBBHHH',sport,dport,1,1,80,flags,65535,0,0);body=body[:16]+struct.pack('!H',check(a+b+struct.pack('!BBH',0,6,len(body))+body))+body[18:]
 else:body=struct.pack('!HHHH',sport,dport,8,0)
 ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(body),1,0,64,proto,0,a,b);ip=ip[:10]+struct.pack('!H',check(ip))+ip[12:]
 dstmac=bytes.fromhex((P('/sys/class/net')/iface/'address').read_text().strip().replace(':',''));srcmac=bytes.fromhex((P('/sys/class/net')/(iface+'-peer')/'address').read_text().strip().replace(':',''))
 with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as sock:sock.bind((iface+'-peer',0));sock.send(dstmac+srcmac+b'\x08\x00'+ip+body)
 time.sleep(.04)
def members(name):
 data=json.loads(subprocess.check_output(['nft','-j','list','set','inet','natdeck_guard',name]));return json.dumps([r['set'].get('elem',[]) for r in data['nftables'] if 'set' in r])
send('client','192.0.2.2','198.51.100.2',41000,53,17);assert '192.0.2.2' not in members('quic_udp')
send('client','192.0.2.2','198.51.100.2',41000,443,17);assert '192.0.2.2' in members('quic_udp')
send('client','192.0.2.2','198.51.100.2',41001,443);assert '41001' in members('quic_syn')
send('server','198.51.100.2','192.0.2.2',443,41001,flags=18);assert '41001' in members('quic_synack')
send('client','192.0.2.2','198.51.100.2',41001,443,flags=16);assert '192.0.2.2' in members('quic_tcp');assert '192.0.2.2' in members('quic_learned')
send('client','192.0.2.2','198.51.100.129',41002,443,17);assert '198.51.100.129' not in members('quic_udp')
print('PASS: UDP 443, SYN, SYNACK, ACK, learned destination, non-443 and excluded destination')
`
 out:=mustRun(t,Command{Args:[]string{"python3","-c",script}});fmt.Print(out)
}

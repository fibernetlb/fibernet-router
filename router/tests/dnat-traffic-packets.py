import json,os,pathlib,subprocess,sys,time
assert os.environ.get('NATDECK_ISOLATED_NETNS')=='1'
assert {x['ifname'] for x in json.loads(subprocess.check_output(['ip','-j','link']))}=={'lo','eth0'},'Refusing non-test network'
root=pathlib.Path(sys.argv[1]);series=sys.argv[2]
def run(*args,input=None):return subprocess.check_output(args,input=input,stderr=subprocess.STDOUT).decode()
children=[]
def ns():
 p=subprocess.Popen(['unshare','-n','sleep','60']);children.append(p)
 for i in range(100):
  if os.readlink('/proc/%s/ns/net'%p.pid)!=os.readlink('/proc/self/ns/net'):return p.pid
  time.sleep(.01)
 raise RuntimeError('namespace timeout')
def inside(pid,*args):return run('nsenter','-t',str(pid),'-n',*args)
def count():
 entries=json.loads(run('nft','-j','list','counters','table','ip','natdeck_dnat_traffic'))['nftables']
 return {x['counter']['name']:x['counter'] for x in entries if 'counter'in x}
try:
 client=ns();server=ns()
 for name,peer,pid,ip,gw in [('wan','wc',client,'10.200.1.2/24','10.200.1.1'),('lan','lc',server,'192.0.2.2/24','192.0.2.1')]:
  run('ip','link','add',name,'type','veth','peer','name',peer);run('ip','link','set',peer,'netns',str(pid));run('ip','addr','add',gw+'/24','dev',name);run('ip','link','set',name,'up')
  inside(pid,'ip','link','set','lo','up');inside(pid,'ip','addr','add',ip,'dev',peer);inside(pid,'ip','link','set',peer,'up');inside(pid,'ip','route','add','default','via',gw)
 run('sysctl','-w','net.ipv4.ip_forward=1')
 for path in ['dnat.nft','traffic.nft']:run('nft','-f',str(root/path))
 run('nft','-f','-',input=b'table ip lower_label { chain p { type filter hook prerouting priority -110; policy accept; ct state new ct label set 3; }\n}\n'.replace(b'\\n',b'\n'))
 script="import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('192.0.2.2',4444));\nwhile True:\n data,addr=s.recvfrom(65535);s.sendto(data,addr)"
 service=subprocess.Popen(['nsenter','-t',str(server),'-n','python3','-u','-c',script]);children.append(service);time.sleep(.1)
 script="import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2);s.connect(('203.0.113.10',8443));\nfor line in sys.stdin:\n n=int(line);\n for i in range(n):s.send(b'x'*1000);assert len(s.recv(65535))==1000\n print(n,flush=True)"
 traffic=subprocess.Popen(['nsenter','-t',str(client),'-n','python3','-u','-c',script],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);children.append(traffic)
 def send(n):
  traffic.stdin.write(str(n)+'\n');traffic.stdin.flush();assert traffic.stdout.readline().strip()==str(n),traffic.stderr.read() if traffic.poll()!=None else 'packet timeout'
 send(100);a=count();assert a[series+'_in']['packets']==100,a;assert a[series+'_out']['packets']==100,a
 assert a[series+'_in']['bytes']==102800,a;assert a[series+'_out']['bytes']==102800,a
 # Verify preservation of a foreign low label bit on actual forwarded traffic.
 run('nft','-f','-',input=b'add counter ip natdeck_dnat_traffic preserved {}\nadd rule ip natdeck_dnat_traffic forwarded ct label & 3 == 3 counter name preserved\n'.replace(b'\\n',b'\n'))
 send(20);b=count();assert b['preserved']['packets']==40,b
 # Existing NAT sessions continue and remain counted after removing the mapping.
 run('nft','flush','chain','ip','natdeck_dnat','prerouting');send(30);c=count();assert c[series+'_in']['packets']==150,c;assert c[series+'_out']['packets']==150,c
 # An older flow without its rule label is reported honestly, not guessed.
 run('nft','-f','-',input=b'table ip older_nat { chain p { type nat hook prerouting priority -102; policy accept; udp dport 8444 ct mark set 0x4e4600fe dnat to 192.0.2.2:4444; }\n}\n')
 old="import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2);s.connect(('203.0.113.10',8444));\nfor i in range(10):s.send(b'x'*1000);assert len(s.recv(65535))==1000"
 inside(client,'python3','-c',old);d=count();assert d['unassigned_in']['packets']==10,d;assert d['unassigned_out']['packets']==10,d;assert d[series+'_in']['packets']==150,d
 print(json.dumps({'result':'PASS','packetsPerDirection':150,'IPv4BytesPer100Packets':102800,'lowerLabelBitsPreserved':True,'disabledMappingExistingFlowCounted':True,'unassignedOlderConnections':True}))
finally:
 for p in reversed(children):
  p.terminate()
 for p in reversed(children):
  try:p.wait(timeout=3)
  except subprocess.TimeoutExpired:p.kill();p.wait()

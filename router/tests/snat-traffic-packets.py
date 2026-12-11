import json,os,pathlib,subprocess,sys,time
assert os.environ.get('NATDECK_ISOLATED_NETNS')=='1'
assert {x['ifname']for x in json.loads(subprocess.check_output(['ip','-j','link']))}=={'lo'},'Refusing a non-test network'
root=pathlib.Path(sys.argv[1]);ids=json.loads((root/'ids.json').read_text());series=ids['id'];children=[]
def run(*args,input=None):
 try:return subprocess.check_output(args,input=input,text=True,stderr=subprocess.STDOUT)
 except subprocess.CalledProcessError as e:print(e.output,file=sys.stderr);raise
def ns():
 p=subprocess.Popen(['unshare','-n','sleep','90']);children.append(p)
 for _ in range(100):
  if os.readlink('/proc/%s/ns/net'%p.pid)!=os.readlink('/proc/self/ns/net'):return p.pid
  time.sleep(.01)
 raise RuntimeError('namespace timeout')
def inside(pid,*args):return run('nsenter','-t',str(pid),'-n',*args)
def counters(table):return {x['counter']['name']:x['counter']for x in json.loads(run('nft','-j','list','counters','table','ip',table))['nftables']if'counter'in x}
try:
 client,server=ns(),ns();run('ip','link','set','lo','up')
 for name,peer,pid,ip,gw in [('lan','lc',client,'192.0.2.2/24','192.0.2.1'),('wan','ws',server,'10.200.1.2/24','10.200.1.1')]:
  run('ip','link','add',name,'type','veth','peer','name',peer);run('ip','link','set',peer,'netns',str(pid));run('ip','addr','add',gw+'/24','dev',name);run('ip','link','set',name,'up');inside(pid,'ip','link','set','lo','up');inside(pid,'ip','addr','add',ip,'dev',peer);inside(pid,'ip','link','set',peer,'up');inside(pid,'ip','route','add','default','via',gw)
 run('sysctl','-w','net.ipv4.ip_forward=1')
 run('nft','-f','-',input='table ip legacy_nat { chain p { type nat hook postrouting priority 100; policy accept; iifname "lan" oifname "wan" snat to 203.0.113.10; }\n}\n')
 service="import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('10.200.1.2',4444));\nwhile True:\n data,addr=s.recvfrom(65535);assert addr[0] in ['203.0.113.10','203.0.113.20'],addr;s.sendto(data,addr)"
 proc=subprocess.Popen(['nsenter','-t',str(server),'-n','python3','-u','-c',service]);children.append(proc);time.sleep(.1)
 def connection(destination,port,sourceport=0):
  code="import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2);s.bind(('192.0.2.2',%s));s.connect(('%s',%s));\nfor line in sys.stdin:\n n=int(line);\n for i in range(n):s.send(b'x'*1000);assert len(s.recv(65535))==1000\n print(n,flush=True)"%(sourceport,destination,port)
  process=subprocess.Popen(['nsenter','-t',str(client),'-n','python3','-u','-c',code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);children.append(process)
  def send(n):
   process.stdin.write(str(n)+'\n');process.stdin.flush();assert process.stdout.readline().strip()==str(n),'packet exchange failed'
  return send
 prior=connection('10.200.1.2',4444);prior(3)
 run('nft','-f','-',input='table ip enable_labels { chain p { type filter hook prerouting priority -140; policy accept; udp sport 65000 ct label set 1; }\n}\n')
 prior_labels=connection('10.200.1.2',4444);prior_labels(3)
 for file in ['snat.nft','traffic.nft','dnat-traffic.nft']:run('nft','-f',str(root/file))
 prior(10);prior_labels(10);recovered=counters('natdeck_snat_traffic')
 assert recovered[series+'_legacy_in']['packets']==10 and recovered[series+'_legacy_out']['packets']==10,recovered
 assert recovered['unassigned_in']['packets']==10 and recovered['unassigned_out']['packets']==10,recovered
 assert recovered['recovery_connections']['packets']==1 and recovered['recovery_unsupported']['packets']==1,recovered
 # Cache an unsupported flow, preserving forwarding and avoiding repeated attempts.
 prior(5);assert counters('natdeck_snat_traffic')['recovery_unsupported']['packets']==1
 run('nft','delete','table','ip','legacy_nat');run('nft','reset','counters','table','ip','natdeck_snat_traffic')
 first=connection('10.200.1.2',4444);first(100);a=counters('natdeck_snat_traffic');assert a[series+'_in']['packets']==100 and a[series+'_out']['packets']==100,a;assert a[series+'_in']['bytes']==102800 and a[series+'_out']['bytes']==102800,a
 # A second matching lower row must never claim packets owned by the first.
 if 'secondId'in ids:assert a[ids['secondId']+'_in']['packets']==0 and a[ids['secondId']+'_out']['packets']==0,a
 # Actual DNAT+SNAT flow: both independent label slots must remain intact.
 run('nft','-f','-',input='table ip test_dnat { chain p { type nat hook prerouting priority -101; policy accept; udp dport 8443 ct mark set 0x4e4600fe '+ids['dnatLabel']+' dnat to 10.200.1.2:4444; }\n}\n')
 double=connection('198.51.100.20',8443);double(100);b=counters('natdeck_snat_traffic');d=counters('natdeck_dnat_traffic');assert b[series+'_in']['packets']==200 and b[series+'_out']['packets']==200,b;assert d[ids['dnatId']+'_in']['packets']==100 and d[ids['dnatId']+'_out']['packets']==100,d
 # An occupied foreign lower slot must not prevent translation or be overwritten.
 run('nft','-f','-',input='table ip foreign_label { chain p { type filter hook prerouting priority -150; policy accept; udp sport 5555 ct state new ct label set 3; }\n}\nadd counter ip natdeck_snat_traffic preserved {}\nadd rule ip natdeck_snat_traffic forwarded ct label & 3 == 3 counter name preserved\n')
 foreign=connection('10.200.1.2',4444,5555);foreign(10);c=counters('natdeck_snat_traffic');assert c['unassigned_in']['packets']==10 and c['unassigned_out']['packets']==10,c;assert c['preserved']['packets']==20,c
 # Removing the mapping doesn't break or hide already translated sessions.
 run('nft','flush','chain','ip','natdeck_snat','postrouting');first(30);c=counters('natdeck_snat_traffic');assert c[series+'_in']['packets']==230 and c[series+'_out']['packets']==230,c
 # Old sessions without a managed owner are reported honestly as Unassigned.
 run('nft','-f','-',input='add rule ip natdeck_snat postrouting iifname "lan" oifname "wan" snat to 203.0.113.10\n');old=connection('10.200.1.2',4444);old(10);c=counters('natdeck_snat_traffic');assert c['unassigned_in']['packets']==10 and c['unassigned_out']['packets']==10,c;assert c[series+'_legacy_in']['packets']==10 and c[series+'_legacy_out']['packets']==10,c
 # Recover a confirmed DNAT+SNAT flow using the translated destination port,
 # original source port, original client and actual public pool, not wire tuple guesses.
 run('nft','delete','table','ip','natdeck_snat_traffic')
 run('nft','flush','chain','ip','natdeck_snat','postrouting')
 run('nft','-f','-',input='add rule ip natdeck_snat postrouting udp sport 6002 snat to 203.0.113.20\nadd rule ip natdeck_snat postrouting iifname "lan" oifname "wan" snat to 203.0.113.10\n')
 matched=connection('198.51.100.20',8443,6000);matched(2)
 wrongport=connection('198.51.100.20',8443,6001);wrongport(2)
 wrongpool=connection('198.51.100.20',8443,6002);wrongpool(2)
 run('nft','-f',str(root/'match-traffic.nft'))
 matched(30);wrongport(30);wrongpool(30);m=counters('natdeck_snat_traffic');mi=ids['matchId']
 assert m[mi+'_legacy_in']['packets']==30 and m[mi+'_legacy_out']['packets']==30,m
 assert m[mi+'_in']['packets']==30 and m[mi+'_out']['packets']==30,m
 assert m['unassigned_in']['packets']==60 and m['unassigned_out']['packets']==60,m
 assert m['recovery_connections']['packets']==1,m
 print(json.dumps({'result':'PASS','packetsPerDirection':230,'IPv4BytesPer100Packets':102800,'firstMatchingRuleOwnsTraffic':True,'DNATLabelsAndCountersPreserved':True,'foreignLowLabelPreservedAndNATStillWorks':True,'disabledMappingExistingFlowCounted':True,'olderConnectionsRecoveredWithoutReconnect':True,'preTrackingConnectionsStillForwardWithoutLabelExtension':True,'unsupportedAttemptsNegativelyCached':True,'DNATTranslatedPortsAndPublicPoolVerified':True,'nonMatchingPortAndPoolRemainUnassigned':True}))
finally:
 for process in reversed(children):process.terminate()
 for process in reversed(children):
  try:process.wait(timeout=3)
  except subprocess.TimeoutExpired:process.kill();process.wait()

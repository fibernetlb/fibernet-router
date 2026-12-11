import argparse,copy,hashlib,json,os,pathlib,re,socket,subprocess,sys,time
P=pathlib.Path
DEFAULT_STATE=P('/var/lib/natdeck/tuning')
STATE=DEFAULT_STATE
READ_ONLY=False
CACHE=None

def run(*args):return subprocess.check_output(args,text=True,stderr=subprocess.STDOUT,timeout=8)
def read(path):return P(path).read_text().strip()
def save(path,value):
 path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);temp=path.with_name(path.name+'.tmp');temp.write_text(json.dumps(value,indent=2));temp.chmod(0o600);os.replace(temp,path)
def load(path,default=None):return json.loads(path.read_text()) if path.exists() else default
def cpulist(value):
 result=[]
 for block in value.split(','):
  nums=list(map(int,block.split('-')))
  if len(nums)>2 or not nums or nums[0]>nums[-1] or min(nums)<0 or max(nums)>4095:raise ValueError('Invalid CPU list')
  result+=list(range(nums[0],nums[-1]+1))
 return sorted(set(result))
def online():return cpulist(read('/sys/devices/system/cpu/online'))
def mask(cpus):
 value=sum(1<<cpu for cpu in cpus);parts=[]
 while value:parts.insert(0,format(value&0xffffffff,'08x'));value>>=32
 return ','.join(parts) if parts else '0'
def maskcpus(value):return [cpu for cpu in online() if int(value.replace(',',''),16)&(1<<cpu)]
def physical():return sorted(p.name for p in P('/sys/class/net').iterdir() if (p/'device').is_dir())
def validate_iface(iface):
 if not isinstance(iface,str) or not re.fullmatch('[a-zA-Z][a-zA-Z0-9_.-]{0,14}',iface) or iface not in physical():raise ValueError('Choose a present physical Ethernet interface')
 return P('/sys/class/net')/iface

def queue_irqs(iface):
 result={};lines=read('/proc/interrupts').splitlines();count=len(lines[0].split())
 for line in lines:
  parts=line.split();match=re.fullmatch(re.escape(iface)+r'-TxRx-(\d+)',parts[-1]) if parts else None
  if match:result[int(match[1])]={'irq':int(parts[0].rstrip(':')),'count':sum(map(int,parts[1:count+1]))}
 return result

def fields(iface,proto):
 out=run('ethtool','-n',iface,'rx-flow-hash',proto)
 value=''
 for text,letter in [('IP SA','s'),('IP DA','d'),('L4 bytes 0 & 1','f'),('L4 bytes 2 & 3','n')]:
  if text in out:value+=letter
 if not value:raise ValueError('No supported '+proto+' receive hash fields')
 return value

def capture(iface):
 base=validate_iface(iface);irqs=queue_irqs(iface);rx=sorted((p for p in (base/'queues').glob('rx-*')),key=lambda p:int(p.name[3:]));tx=sorted((p for p in (base/'queues').glob('tx-*')),key=lambda p:int(p.name[3:]));hashes={};errors={}
 if len(rx)!=len(irqs) or not rx:raise ValueError('This NIC driver does not expose one combined queue interrupt per RX queue')
 for proto in ['udp4','udp6']:
  try:hashes[proto]=fields(iface,proto)
  except Exception as error:hashes[proto]=None;errors[proto]=str(error)[:200]
 return {'interface':iface,'irqs':{str(q):read('/proc/irq/'+str(v['irq'])+'/smp_affinity_list') for q,v in irqs.items()},'rps':{p.name:read(p/'rps_cpus') for p in rx},'xps':{p.name:read(p/'xps_cpus') for p in tx},'hashes':hashes,'hashErrors':errors}

def validate(profile):
 allowed={'interface','cpus','spreadIRQs','alignXPS','udpPorts','rpsMode','persistAtBoot'}
 if not isinstance(profile,dict) or set(profile)!=allowed:raise ValueError('Invalid tuning profile fields')
 validate_iface(profile['interface']);cpus=profile['cpus']
 if not isinstance(cpus,list) or not cpus or len(cpus)>256 or any(type(cpu) is not int or cpu not in online() for cpu in cpus) or len(set(cpus))!=len(cpus):raise ValueError('Select distinct online CPUs')
 for key in ['spreadIRQs','alignXPS','udpPorts','persistAtBoot']:
  if type(profile[key]) is not bool:raise ValueError('Tuning switches must be boolean')
 if profile['rpsMode'] not in ['off','spread']:raise ValueError('RPS must be off or spread')

def write_value(path,value):
 if read(path)!=value:P(path).write_text(value)

def write_mask(path,value):
 if int(read(path).replace(',',''),16)!=int(value.replace(',',''),16):P(path).write_text(value)

def restore_snapshot(snap):
 iface=snap['interface'];base=validate_iface(iface);irqs=queue_irqs(iface)
 for proto,value in snap['hashes'].items():
  if value is not None and fields(iface,proto)!=value:run('ethtool','-N',iface,'rx-flow-hash',proto,value)
 for q,value in snap['irqs'].items():
  if int(q) not in irqs:raise ValueError('Queue topology changed; previous IRQ assignment cannot be restored')
  if not set(cpulist(value))<=set(online()):raise ValueError('Previous assignment includes an offline CPU')
  write_value('/proc/irq/'+str(irqs[int(q)]['irq'])+'/smp_affinity_list',value)
 for category,filename in [('rps','rps_cpus'),('xps','xps_cpus')]:
  for queue,value in snap[category].items():
   if not re.fullmatch(('rx-' if category=='rps' else 'tx-')+r'\d+',queue) or not re.fullmatch(r'[0-9a-fA-F,]+',value):raise ValueError('Invalid saved queue mask')
   write_mask(base/'queues'/queue/filename,value)

def apply_values(profile):
 validate(profile);iface=profile['interface'];base=validate_iface(iface);irqs=queue_irqs(iface);cpus=profile['cpus']
 for proto in ['udp4','udp6']:
  target='sdfn' if profile['udpPorts'] else 'sd'
  if fields(iface,proto)!=target:run('ethtool','-N',iface,'rx-flow-hash',proto,target)
 for position,q in enumerate(sorted(irqs)):
  cpu=cpus[position%len(cpus)]
  if profile['spreadIRQs']:write_value('/proc/irq/'+str(irqs[q]['irq'])+'/smp_affinity_list',str(cpu))
  if profile['alignXPS']:
   tx=base/'queues'/('tx-'+str(q))/'xps_cpus'
   if tx.exists():write_mask(tx,mask([cpu]))
 for queue in (base/'queues').glob('rx-*'):write_mask(queue/'rps_cpus',mask(cpus) if profile['rpsMode']=='spread' else '0')
 result=capture(iface)
 for position,q in enumerate(sorted(irqs)):
  if profile['spreadIRQs'] and cpulist(result['irqs'][str(q)])!=[cpus[position%len(cpus)]]:raise RuntimeError('IRQ affinity verification failed')
 for proto in ['udp4','udp6']:
  if result['hashes'][proto]!=('sdfn' if profile['udpPorts'] else 'sd'):raise RuntimeError('UDP hash verification failed')
 for position,q in enumerate(sorted(irqs)):
  if profile['alignXPS'] and maskcpus(result['xps'].get('tx-'+str(q),'0'))!=[cpus[position%len(cpus)]]:raise RuntimeError('XPS verification failed')
 for value in result['rps'].values():
  if maskcpus(value)!=(sorted(cpus) if profile['rpsMode']=='spread' else []):raise RuntimeError('RPS verification failed')
 return result

def raw_profile():return (STATE/'config.json').read_bytes() if (STATE/'config.json').exists() else b''
def revision():return hashlib.sha256(raw_profile()).hexdigest()
def default_profile(iface):return {'interface':iface,'cpus':online(),'spreadIRQs':True,'alignXPS':True,'udpPorts':True,'rpsMode':'off','persistAtBoot':True}

def sampling(irqs):
 global CACHE
 stamp=time.monotonic();stats={}
 for line in read('/proc/stat').splitlines():
  parts=line.split()
  if re.fullmatch(r'cpu\d+',parts[0]):stats[int(parts[0][3:])]=list(map(int,parts[1:9]))
 loads={};rates={}
 if CACHE:
  previousTime,previousStats,previousIRQ=CACHE;elapsed=stamp-previousTime
  for cpu,values in stats.items():
   if cpu not in previousStats:continue
   delta=[a-b for a,b in zip(values,previousStats[cpu])];total=sum(delta)
   if total>0:loads[str(cpu)]={'busy':round(100*(total-delta[3]-delta[4])/total,2),'softirq':round(100*delta[6]/total,2)}
  if elapsed>0:
   for q,v in irqs.items():
    if q in previousIRQ:rates[str(q)]=round(max(0,v['count']-previousIRQ[q]['count'])/elapsed,1)
 CACHE=(stamp,stats,{q:v.copy() for q,v in irqs.items()});return loads,rates

def status(iface=None):
 profile=load(STATE/'config.json');interfaces=physical()
 if not interfaces:raise ValueError('No physical NIC available')
 iface=iface or ((profile or {}).get('interface') if (profile or {}).get('interface') in interfaces else interfaces[0]);snap=capture(iface);irqs=queue_irqs(iface);loads,rates=sampling(irqs);rows=[]
 for q,v in sorted(irqs.items()):rows.append({'queue':q,'irq':v['irq'],'cpus':cpulist(snap['irqs'][str(q)]),'effectiveCPUs':read('/proc/irq/'+str(v['irq'])+'/effective_affinity_list'),'irqPerSecond':rates.get(str(q)),'rpsCPUs':maskcpus(snap['rps'].get('rx-'+str(q),'0')),'xpsCPUs':maskcpus(snap['xps'].get('tx-'+str(q),'0'))})
 return {'installed':True,'readOnly':READ_ONLY,'revision':revision(),'profile':profile,'defaults':default_profile(iface),'interfaces':interfaces,'onlineCPUs':online(),'queues':rows,'hashes':snap['hashes'],'hashErrors':snap['hashErrors'],'cpuLoad':loads,'hasPrevious':(STATE/'previous.json').exists(),'interface':iface,'lastError':load(STATE/'last-error.json','')}

def apply_profile(profile,expected=None):
 if READ_ONLY:raise ValueError('Read-only tuning preview')
 if expected is not None and expected!=revision():raise ValueError('Tuning settings changed; refresh before applying')
 if P('/var/lib/natdeck/pending.json').exists():raise ValueError('Keep or roll back pending network changes first')
 validate(profile);before=capture(profile['interface']);old=load(STATE/'config.json');save(STATE/'pending.json',{'snapshot':before,'profile':old})
 try:
  apply_values(profile);save(STATE/'previous.json',{'snapshot':before,'profile':old});save(STATE/'config.json',profile);(STATE/'pending.json').unlink();(STATE/'last-error.json').unlink(missing_ok=True)
 except Exception:
  restore_snapshot(before);(STATE/'pending.json').unlink(missing_ok=True);raise
 return status(profile['interface'])

def restore_previous(expected):
 if READ_ONLY:raise ValueError('Read-only tuning preview')
 if expected!=revision():raise ValueError('Tuning settings changed; refresh before restoring')
 if P('/var/lib/natdeck/pending.json').exists():raise ValueError('Keep or roll back pending network changes first')
 previous=load(STATE/'previous.json')
 if previous is None:raise ValueError('No previous tuning snapshot')
 current=capture(previous['snapshot']['interface']);profile=load(STATE/'config.json');save(STATE/'pending.json',{'snapshot':current,'profile':profile})
 try:
  restore_snapshot(previous['snapshot']);save(STATE/'previous.json',{'snapshot':current,'profile':profile})
  if previous['profile'] is None:(STATE/'config.json').unlink(missing_ok=True)
  else:save(STATE/'config.json',previous['profile'])
  (STATE/'pending.json').unlink();(STATE/'last-error.json').unlink(missing_ok=True)
 except Exception:
  restore_snapshot(current);(STATE/'pending.json').unlink(missing_ok=True);raise
 return status(previous['snapshot']['interface'])

def boot():
 pending=load(STATE/'pending.json')
 if pending:
  restore_snapshot(pending['snapshot'])
  if pending['profile'] is None:(STATE/'config.json').unlink(missing_ok=True)
  else:save(STATE/'config.json',pending['profile'])
  (STATE/'pending.json').unlink()
 profile=load(STATE/'config.json')
 if profile and profile['persistAtBoot']:
  before=capture(profile['interface'])
  try:apply_values(profile)
  except Exception:restore_snapshot(before);raise

def serve(path):
 path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);path.unlink(missing_ok=True)
 if not READ_ONLY:
  try:boot();(STATE/'last-error.json').unlink(missing_ok=True)
  except Exception as error:save(STATE/'last-error.json',str(error)[:500])
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
  server.bind(str(path));path.chmod(0o600);server.listen(8)
  while True:
   conn,_=server.accept()
   with conn:
    conn.settimeout(15)
    try:
     raw=conn.makefile('rb').readline(16385)
     if len(raw)>16384 or not raw.endswith(b'\n'):raise ValueError('Tuning request too large')
     request=json.loads(raw);action=request.get('action')
     if action=='status':result=status(request.get('interface'))
     elif action=='apply':result=apply_profile(request['profile'],request['revision'])
     elif action=='restore':result=restore_previous(request['revision'])
     else:raise ValueError('Unknown tuning action')
     conn.sendall((json.dumps({'result':result})+'\n').encode())
    except Exception as error:
     try:conn.sendall((json.dumps({'error':str(error)[:2000]})+'\n').encode())
     except OSError:pass

if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('action',choices=['status','apply','serve']);parser.add_argument('--interface');parser.add_argument('--state-dir',default=str(DEFAULT_STATE));parser.add_argument('--socket',default='/run/natdeck-tuning/control.sock');parser.add_argument('--read-only',action='store_true');args=parser.parse_args();STATE=P(args.state_dir);READ_ONLY=args.read_only
 try:
  if args.action=='status':print(json.dumps(status(args.interface),indent=2))
  elif args.action=='apply':print(json.dumps(apply_profile(json.load(sys.stdin)),indent=2))
  else:serve(P(args.socket))
 except Exception as error:print(str(error),file=sys.stderr);sys.exit(1)

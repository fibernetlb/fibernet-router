"""Root-only Unix-socket jobs for dashboard updates and encrypted backup/restore."""
import base64,copy,datetime,importlib.util,json,os,pathlib,re,secrets,signal,socket,socketserver,stat,sys,threading,time
import common,update
spec=importlib.util.spec_from_file_location('restore_config',pathlib.Path(__file__).with_name('config.py'));restore=importlib.util.module_from_spec(spec);spec.loader.exec_module(restore)
LIMIT=16*1024*1024;WIRE=24*1024*1024;WEB=common.ADMIN/'web';SOCKET='/run/fibernet-maintenance/control.sock'
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def token(v):
 if not isinstance(v,str)or not re.fullmatch(r'[a-f0-9]{32}',v):raise ValueError('Invalid maintenance item')
 return v
class Manager:
 def __init__(self,directory=WEB,runner=None):
  self.root=pathlib.Path(directory);self.root.mkdir(mode=0o700,parents=True,exist_ok=True);os.chmod(self.root,0o700)
  self.lock=threading.RLock();self.worker=None;self.runner=runner or self.execute;self.jobs=[];self.stages=[];self.files={};self.checked=None
  p=self.root/'state.json'
  if p.exists():
   d=json.loads(p.read_text());self.jobs=d.get('jobs',[])[-16:];self.stages=d.get('stages',[]);self.files=d.get('files',{});self.checked=d.get('checked')
   for j in self.jobs:
    if j['status']=='running':j.update(status='failed',error='Maintenance service restarted. Check router health before retrying.',finished=now())
  self.save()
 def save(self):common.json_write(self.root/'state.json',{'jobs':self.jobs[-16:],'stages':self.stages,'files':self.files,'checked':self.checked})
 def view(self):
  with self.lock:
   expired=False
   for ident,entry in list(self.files.items()):
    if entry['expires']<time.time():
     (self.root/(ident+'.fnbak')).unlink(missing_ok=True);self.files.pop(ident);expired=True
   if expired:self.save()
   pending=None;p=common.ADMIN/'restore-pending.json'
   if p.exists():pending=json.loads(p.read_text())
   previous=None;p=common.ADMIN/'previous.json'
   if p.exists():previous=json.loads(p.read_text()).get('version')
   return {'available':True,'current':update.current(),'source':json.loads(update.CONFIG.read_text()),'automaticInstallation':False,'checked':self.checked,'jobs':copy.deepcopy(self.jobs[-16:]),'restorePending':pending,'stages':copy.deepcopy(self.stages),'rollbackVersion':previous,'physicalInterfaces':sorted(p.name for p in pathlib.Path('/sys/class/net').iterdir()if(p/'device').exists()),'maxBackupBytes':LIMIT}
 def start(self,request):
  action=request.get('action');ident=token(request.get('requestId'))
  if action not in ('check','install','rollback','backup','stage','remap','apply','keep','discard'):raise ValueError('Unknown maintenance action')
  with self.lock:
   old=next((j for j in self.jobs if j['id']==ident),None)
   if old:
    if old['action']!=action:raise ValueError('Request ID is already used')
    return copy.deepcopy(old)
   if any(j['status']=='running'for j in self.jobs):raise ValueError('Another maintenance job is running; wait for it to finish')
   if action in ('install','rollback','apply','keep','discard')and request.get('confirmed')is not True:raise ValueError('Confirm this maintenance action first')
   if action=='install':
    update.version(request.get('tag',''))
    if not self.checked or self.checked['tag']!=request['tag']:raise ValueError('Check and verify this release first')
   if action=='backup'and not 12<=len(request.get('passphrase',''))<=256:raise ValueError('Use a backup passphrase with 12–256 characters')
   job={'id':ident,'action':action,'status':'running','started':now()};self.jobs.append(job);self.jobs=self.jobs[-16:];self.save()
   self.worker=threading.Thread(target=self.work,args=(ident,dict(request)),daemon=False);self.worker.start();return copy.deepcopy(job)
 def work(self,ident,request):
  try:result=self.runner(request);error=None
  except Exception as e:
   result=None;error=(str(e)or'Maintenance operation failed')[:800]
   if request.get('passphrase'):error=error.replace(request['passphrase'],'[redacted]')
  finally:request.pop('passphrase',None);request.pop('data',None)
  with self.lock:
   job=next(j for j in self.jobs if j['id']==ident);job.update(status='failed'if error else'succeeded',finished=now())
   if error:job['error']=error
   else:job['result']=result
   self.save()
 def stage_info(self,ident):
  directory=restore.staged(ident);info=json.loads((directory/'restore-info.json').read_text());config=json.loads((directory/'config.json').read_text());api=common.API();current=api.call('config')
  summary={k:info.get(k)for k in ('id','sourceCreated','interfaceMap','netwatchMonitorsDisabled','managementSettingsPreserved')}
  summary.update(sourceInterfaces=info.get('sourceInterfaces')or sorted(set([i['name']for i in config.get('interfaces',[])]+[v['parent']for v in config.get('vlans',[])])),counts={k:len(config.get(k,[]))for k in ['interfaces','addresses','vlans','routes','sourceNATRules','destinationNATRules','routingRules','policyRules','vrfClients']})
  try:
   for key in ('managementAddress','routerDefaultRoute'):
    if config.get(key)!=current.get(key):raise ValueError('Management settings changed since staging. Upload and stage the backup again.')
   plan=api.call('plan',config,api.revision);summary.update(valid=True,steps=len(plan.get('steps')or []))
  except Exception as e:summary.update(valid=False,validationError=str(e)[:800])
  return summary
 def known_stage(self,ident):
  if not any(s['id']==ident for s in self.stages):raise ValueError('Choose a restore staged in this dashboard')
  return restore.staged(ident)
 def update_stage(self,ident):
  summary=self.stage_info(ident)
  with self.lock:self.stages=[s for s in self.stages if s['id']!=ident]+[summary];self.save()
  return summary
 def execute(self,r):
  a=r['action']
  if a=='check':
   item=update.release();result={'tag':item['tag'],'signatureVerified':True,'checkedAt':now(),'updateAvailable':update.version(item['tag'])>update.version(update.current()['version'])}
   with self.lock:self.checked=result;self.save()
   return result
  if a=='install':return update.install(r['tag'],True)
  if a=='rollback':return update.rollback(True)
  if a=='backup':
   if len(self.files)>=16:raise ValueError('Download and wait for older temporary backups to expire before creating another')
   ident=secrets.token_hex(16);path=self.root/(ident+'.fnbak');result=restore.backup(path,r['passphrase'])
   if path.stat().st_size>LIMIT:path.unlink();raise ValueError('Backup exceeds the 16 MiB dashboard limit. Use fibernet-config backup at the console.')
   result.pop('backup',None)
   with self.lock:self.files[ident]={'expires':time.time()+3600};self.save()
   return {**result,'download':ident,'filename':'fibernet-router-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S')+'.fnbak','expiresInSeconds':3600}
  if a=='stage':
   if len(self.stages)>=8:raise ValueError('Discard an older staged restore first')
   data=base64.b64decode(r.get('data',''),validate=True)
   if len(data)>LIMIT:raise ValueError('Encrypted backup exceeds 16 MiB')
   path=self.root/(secrets.token_hex(16)+'.upload');common.atomic(path,data)
   try:result=restore.stage(path,r.get('passphrase',''),{})
   finally:path.unlink(missing_ok=True)
   info_path=restore.staged(result['stage'])/'restore-info.json';info=json.loads(info_path.read_text());config=json.loads((info_path.parent/'config.json').read_text());info['sourceInterfaces']=sorted(set([i['name']for i in config.get('interfaces',[])]+[v['parent']for v in config.get('vlans',[])]));common.json_write(info_path,info)
   return self.update_stage(result['stage'])
  ident=r.get('stage','')
  if a in ('remap','apply','discard'):directory=self.known_stage(ident)
  if a=='remap':
   info=json.loads((directory/'restore-info.json').read_text());mapping=r.get('mapping',{});physical=self.view()['physicalInterfaces'];sources=info.get('sourceInterfaces',[])
   if not isinstance(mapping,dict)or any(k not in sources or v not in physical for k,v in mapping.items()):raise ValueError('Choose interface mappings from the available cards')
   if info.get('interfaceMap'):raise ValueError('Upload the original backup again to change an existing mapping')
   api=common.API();current=api.call('config')
   for name in info['files']:
    value=restore.replace_interfaces(json.loads((directory/name).read_text()),mapping)
    if name=='config.json':
     for key in ('managementAddress','routerDefaultRoute'):
      if key in current:value[key]=current[key]
      else:value.pop(key,None)
    common.json_write(directory/name,value)
   info['interfaceMap']=mapping;common.json_write(directory/'restore-info.json',info);return self.update_stage(ident)
  if a=='apply':
   summary=self.update_stage(ident)
   if not summary['valid']:raise ValueError(summary.get('validationError','Staged restore is invalid'))
   return restore.apply_stage(ident)
  if a=='keep':return restore.keep_stage()
  if a=='discard':
   p=common.ADMIN/'restore-pending.json'
   if p.exists()and json.loads(p.read_text()).get('stage')==ident:
    if common.API().call('status').get('pendingDeadline'):raise ValueError('Roll back pending network changes before discarding this restore')
    p.unlink()
   import shutil;shutil.rmtree(directory)
   with self.lock:self.stages=[s for s in self.stages if s['id']!=ident];self.save()
   return {'discarded':True,'stage':ident}
  raise ValueError('Unsupported action')
 def file(self,ident):
  ident=token(ident)
  with self.lock:
   if ident not in self.files or self.files[ident]['expires']<time.time():raise ValueError('Backup download expired; create another encrypted backup')
  return {'data':base64.b64encode((self.root/(ident+'.fnbak')).read_bytes()).decode()}
class Handler(socketserver.StreamRequestHandler):
 def handle(self):
  try:
   import struct
   _,uid,_=struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
   if uid!=0:raise ValueError('Root-only maintenance socket')
   data=self.rfile.readline(WIRE+1)
   if len(data)>WIRE or not data.endswith(b'\n'):raise ValueError('Maintenance request exceeds its size limit')
   request=json.loads(data);action=request.get('action')
   result=self.server.manager.view()if action=='status'else self.server.manager.file(request.get('id'))if action=='file'else self.server.manager.start(request)
   response={'result':result}
  except Exception as e:response={'error':str(e)[:800]}
  self.wfile.write(json.dumps(response,separators=(',',':')).encode()+b'\n')
def main():
 class Service(socketserver.ThreadingUnixStreamServer):daemon_threads=False
 if os.geteuid()!=0:raise ValueError('Run the maintenance service as root')
 path=pathlib.Path(SOCKET);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 if path.exists()or path.is_symlink():
  if path.is_symlink()or not stat.S_ISSOCK(path.stat().st_mode):raise ValueError('Unexpected maintenance socket path')
  path.unlink()
 service=Service(str(path),Handler);os.chmod(path,0o600);service.manager=Manager()
 def stop(*_):threading.Thread(target=service.shutdown,daemon=True).start()
 signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
 try:service.serve_forever()
 finally:
  service.server_close()
  if service.manager.worker:service.manager.worker.join()
  path.unlink(missing_ok=True)
if __name__=='__main__':main()

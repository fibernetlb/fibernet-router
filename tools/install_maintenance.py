"""Install update/backup commands on an existing router without restarting services."""
import argparse,datetime,hashlib,importlib.util,json,os,pathlib,platform,shutil,stat,subprocess,sys,tempfile
KEY_SHA='53cd22e9b703e47e5be83e894c77a970babe63323e9809dbe9207760f20773e3'
ALLOWED={'common.py':('/usr/local/lib/fibernet-router/common.py',0o644),'config.py':('/usr/local/lib/fibernet-router/config.py',0o644),'update.py':('/usr/local/lib/fibernet-router/update.py',0o644),'fibernet-update':('/usr/local/sbin/fibernet-update',0o755),'fibernet-config':('/usr/local/sbin/fibernet-config',0o755),'update.json':('/etc/fibernet-router/update.json',0o644),'release-public.pem':('/usr/share/fibernet-router/release-public.pem',0o644),'release.json':('/var/lib/fibernet-router/release.json',0o600)}
def digest(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def write(path,data,mode):
 path=pathlib.Path(path);path.parent.mkdir(parents=True,exist_ok=True)
 fd,name=tempfile.mkstemp(prefix='.'+path.name+'.',dir=path.parent)
 try:
  with os.fdopen(fd,'wb')as f:f.write(data);f.flush();os.fsync(f.fileno())
  os.chmod(name,mode);os.replace(name,path)
 finally:pathlib.Path(name).unlink(missing_ok=True)
def deploy(payload,backup,prefix=pathlib.Path('/'),writer=write):
 """Write only the explicit maintenance-file allowlist; restore on any failure."""
 prefix=pathlib.Path(prefix);backup=pathlib.Path(backup);backup.mkdir(parents=True,mode=0o700,exist_ok=False);records=[]
 try:
  for name,(relative,mode)in ALLOWED.items():
   target=prefix/relative.lstrip('/');parent=target.parent
   while parent!=prefix and parent!=parent.parent:
    if parent.is_symlink():raise ValueError('Refusing linked maintenance directory: '+str(parent))
    parent=parent.parent
   if target.is_symlink()or(target.exists()and not target.is_file()):raise ValueError('Refusing nonregular target: '+str(target))
   record={'path':relative,'existed':target.exists()}
   if target.exists():
    info=target.stat();record.update(mode=stat.S_IMODE(info.st_mode),uid=info.st_uid,gid=info.st_gid);shutil.copy2(target,backup/name)
   records.append((target,name,record))
   if relative=='/var/lib/fibernet-router/release.json':target.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
   writer(target,(payload/name).read_bytes(),mode)
  write(backup/'restore.json',json.dumps([r for _,_,r in records],indent=2).encode(),0o600)
 except BaseException:
  for target,name,record in reversed(records):
   if record['existed']:
    write(target,(backup/name).read_bytes(),record['mode'])
    if hasattr(os,'chown'):os.chown(target,record['uid'],record['gid'])
   else:target.unlink(missing_ok=True)
  raise
 return backup

def validate(payload):
 if digest(payload/'release-public.pem')!=KEY_SHA:raise ValueError('Unexpected release public key')
 subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(payload/'release-public.pem'),'-rawin','-in',str(payload/'maintenance-manifest.json'),'-sigfile',str(payload/'maintenance-manifest.sig')],check=True,capture_output=True)
 manifest=json.loads((payload/'maintenance-manifest.json').read_text())
 if manifest.get('product')!='fibernet-router-maintenance' or manifest.get('version')!='1.0.0' or set(manifest['files'])!=set(ALLOWED):raise ValueError('Unsupported maintenance manifest')
 for name,sha in manifest['files'].items():
  if not(payload/name).is_file()or(payload/name).is_symlink()or digest(payload/name)!=sha:raise ValueError('Maintenance file verification failed: '+name)
 return manifest

def preflight(payload):
 if os.geteuid()!=0:raise ValueError('Run with sudo')
 release=pathlib.Path('/etc/os-release').read_text()
 if 'ID=ubuntu'not in release or 'VERSION_ID="24.04"'not in release or platform.machine()not in ('x86_64','amd64'):raise ValueError('Requires Ubuntu 24.04 amd64')
 import cryptography,yaml
 manifest=validate(payload)
 if digest('/usr/local/sbin/natdeck')!=manifest['applicationSHA256']:raise ValueError('Existing router binary differs from the tested 1.0.0 baseline')
 existing=pathlib.Path('/var/lib/fibernet-router/release.json')
 if existing.exists()and json.loads(existing.read_text()).get('version')not in ('0.0.0','1.0.0'):raise ValueError('A different maintenance version is already installed')
 sys.path.insert(0,str(payload));import common
 common.API().call('config')
 pids=subprocess.check_output(['systemctl','show','natdeck','frr','--property=MainPID','--value'],text=True)
 return common,manifest,pids

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=['check','install']);parser.add_argument('--payload',required=True);parser.add_argument('--yes',action='store_true');a=parser.parse_args()
 payload=pathlib.Path(a.payload).resolve();common,manifest,pids=preflight(payload)
 if a.action=='check':print(json.dumps({'compatible':True,'commands':['fibernet-update','fibernet-config'],'serviceRestartRequired':False,'files':[v[0]for v in ALLOWED.values()]},indent=2));return
 if not a.yes and input('Type INSTALL to add maintenance commands: ').strip()!='INSTALL':raise ValueError('Installation cancelled')
 stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
 backup=deploy(payload,pathlib.Path('/var/backups/natdeck')/('maintenance-tools-'+stamp))
 if subprocess.check_output(['systemctl','show','natdeck','frr','--property=MainPID','--value'],text=True)!=pids:raise RuntimeError('A router service changed independently during installation; review service health')
 common.API().call('config')
 subprocess.run(['/usr/local/sbin/fibernet-update','check'],check=True)
 print(json.dumps({'installed':True,'version':manifest['version'],'backup':str(backup),'servicesRestarted':False},indent=2))
if __name__=='__main__':
 try:main()
 except Exception as error:print(str(error),file=sys.stderr);sys.exit(1)

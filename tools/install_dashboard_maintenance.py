"""Guarded installation of the Updates & Backup dashboard extension."""
import argparse,datetime,hashlib,json,os,pathlib,shutil,subprocess,sys
sys.path.insert(0,'/usr/local/lib/fibernet-router')
KEY_SHA='53cd22e9b703e47e5be83e894c77a970babe63323e9809dbe9207760f20773e3'
BASELINE='b9ac1cac0b42c7d66adbd40159f6a034750abc1227f05331b35003ad41c502d3'
FILES={'candidate-router','maintenance_service.py','fibernet-maintenance.service','update.py'}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['check','install']);p.add_argument('--payload',required=True);p.add_argument('--yes',action='store_true');a=p.parse_args();payload=pathlib.Path(a.payload).resolve()
 if os.geteuid()!=0:raise ValueError('Run with sudo')
 import common,update
 key=pathlib.Path('/usr/share/fibernet-router/release-public.pem')
 if common.digest(key)!=KEY_SHA:raise ValueError('Unexpected trusted release key')
 common.run('openssl','pkeyutl','-verify','-pubin','-inkey',key,'-rawin','-in',payload/'dashboard-maintenance-manifest.json','-sigfile',payload/'dashboard-maintenance-manifest.sig')
 manifest=json.loads((payload/'dashboard-maintenance-manifest.json').read_text())
 if manifest.get('product')!='fibernet-dashboard-maintenance' or manifest.get('version')!='1.0.1' or set(manifest['files'])!=FILES:raise ValueError('Unsupported extension manifest')
 for name,sha in manifest['files'].items():
  target=payload/name
  if target.is_symlink()or not target.is_file()or common.digest(target)!=sha:raise ValueError('Extension file checksum failed: '+name)
 if common.digest(common.BINARY)!=BASELINE:raise ValueError('Router executable differs from the tested 1.0.0 baseline')
 if (common.STATE/'pending.json').exists():raise ValueError('Keep or roll back pending network changes first')
 helper=pathlib.Path('/usr/local/lib/fibernet-router/maintenance_service.py');unit=pathlib.Path('/etc/systemd/system/fibernet-maintenance.service')
 updater=pathlib.Path('/usr/local/lib/fibernet-router/update.py')
 if common.digest(updater)!=manifest['previousUpdaterSHA256']:raise ValueError('Existing updater differs from the tested maintenance baseline')
 if helper.exists()or helper.is_symlink()or unit.exists()or unit.is_symlink():raise ValueError('A maintenance service already exists; review its upgrade separately')
 api=common.API();api.call('config');candidate=payload/'candidate-router';candidate.chmod(0o755)
 if common.run(common.BINARY,'-render',common.STATE/'config.json',timeout=60)!=common.run(candidate,'-render',common.STATE/'config.json',timeout=60):raise ValueError('Candidate changes the current network plan')
 if a.action=='check':print(json.dumps({'compatible':True,'sameNetworkPlan':True,'version':'1.0.1','newService':'fibernet-maintenance','dashboardRestartRequired':True,'networkServiceRestartRequired':False},indent=2));return
 if not a.yes and input('Type INSTALL to install the dashboard extension: ').strip()!='INSTALL':raise ValueError('Installation cancelled')
 stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');backup=pathlib.Path('/var/backups/natdeck')/('dashboard-maintenance-'+stamp);backup.mkdir(mode=0o700,parents=True)
 old=update.current();old_updater=updater.read_bytes();common.atomic(backup/'update.previous.py',old_updater,0o600);metadata={name:(common.ADMIN/name).read_bytes()if(common.ADMIN/name).exists()else None for name in ('release.json','previous.json')};replaced=False
 try:
  common.atomic(updater,(payload/'update.py').read_bytes(),0o644);common.atomic(helper,(payload/'maintenance_service.py').read_bytes(),0o644);common.atomic(unit,(payload/'fibernet-maintenance.service').read_bytes(),0o644)
  common.run('systemctl','daemon-reload');common.run('systemctl','enable','--now','fibernet-maintenance',timeout=60)
  import socket
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as connection:
   connection.settimeout(10);connection.connect('/run/fibernet-maintenance/control.sock');connection.sendall(b'{"action":"status"}\n');response=json.loads(connection.makefile('rb').readline(1<<20));assert response.get('result',{}).get('available'),response
  common.guarded_binary_replace(candidate,backup);replaced=True
  assert common.API().call('maintenance')['available']
  common.json_write(backup/'release.previous.json',old);common.json_write(common.ADMIN/'previous.json',{'backup':str(backup),'version':old['version']});common.json_write(common.ADMIN/'release.json',{'version':'1.0.1','sha256':manifest['files']['candidate-router']})
  print(json.dumps({'installed':True,'version':'1.0.1','backup':str(backup),'dashboardURL':'https://111.1.1.254:9443/#maintenance','newHelperRunning':True},indent=2))
 except BaseException:
  try:
   if replaced:common.guarded_binary_replace(backup/'natdeck.previous',backup/'rollback')
   for name,data in metadata.items():
    if data is None:(common.ADMIN/name).unlink(missing_ok=True)
    else:common.atomic(common.ADMIN/name,data)
  finally:
   subprocess.run(['systemctl','disable','--now','fibernet-maintenance'],check=False,capture_output=True)
   common.atomic(updater,old_updater,0o644)
   helper.unlink(missing_ok=True);unit.unlink(missing_ok=True);subprocess.run(['systemctl','daemon-reload'],check=False,capture_output=True)
  raise
if __name__=='__main__':
 try:main()
 except Exception as e:print(str(e),file=sys.stderr);sys.exit(1)

"""Exercise the real dashboard/Unix helper inside the disposable ISO guest."""
import json,pathlib,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
def test_dashboard(qa,remote,logs):
 ssh_options=['-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(qa/'known_hosts'),'-i',str(qa/'ssh-key'),'-P','22991']
 for source,name in [(ROOT/'tools/maintenance_service.py','maintenance_service.py'),(ROOT/'packaging/fibernet-maintenance.service','fibernet-maintenance.service'),(ROOT/'candidate-router','candidate-router')]:
  subprocess.run(['scp',*ssh_options,str(source),'fiberqa@127.0.0.1:/home/fiberqa/'+name],check=True,capture_output=True)
 code=r'''import sys,pathlib,json,secrets,time,base64,urllib.request,importlib.util
sys.path.insert(0,'/usr/local/lib/fibernet-router');import common
assert common.run('hostname').strip()=='fibernet-iso-qa'
common.run('install','-m','0644','/home/fiberqa/maintenance_service.py','/usr/local/lib/fibernet-router/maintenance_service.py')
common.run('install','-m','0644','/home/fiberqa/fibernet-maintenance.service','/etc/systemd/system/fibernet-maintenance.service')
common.run('systemctl','daemon-reload');common.run('systemctl','enable','--now','fibernet-maintenance')
result=common.guarded_binary_replace('/home/fiberqa/candidate-router',pathlib.Path('/var/backups/natdeck/ui-maintenance-test'));assert result['verified']
common.json_write(common.ADMIN/'release.json',{'version':'1.0.1','sha256':common.digest(common.BINARY)})
api=common.API();assert api.call('maintenance')['available']
def job(action,**extra):
 r=api.call('maintenance',{'action':action,'requestId':secrets.token_hex(16),**extra});deadline=time.monotonic()+180
 while time.monotonic()<deadline:
  try:
   data=api.call('maintenance');j=next(j for j in data['jobs']if j['id']==r['id'])
   if j['status']=='failed':raise RuntimeError(j.get('error'))
   if j['status']=='succeeded':return j['result']
  except (urllib.error.URLError,ConnectionError):pass
  time.sleep(1)
 raise TimeoutError('Maintenance job did not finish: '+action)
assert job('check')['signatureVerified']
secret=secrets.token_urlsafe(24);backup=job('backup',passphrase=secret)
with api.client.open('https://127.0.0.1:9443/api/maintenance/file?id='+backup['download'],timeout=30)as response:raw=response.read()
spec=importlib.util.spec_from_file_location('restore',pathlib.Path('/usr/local/lib/fibernet-router/config.py'));restore=importlib.util.module_from_spec(spec);spec.loader.exec_module(restore)
doc=restore.decrypt(raw,secret);assert json.loads(base64.b64decode(doc['files']['config.json']))['managementAddress']['cidr']=='10.0.2.15/24'
staged=job('stage',data=base64.b64encode(raw).decode(),passphrase=secret);assert staged['valid'],staged
assert job('apply',stage=staged['id'],confirmed=True)['provisional'];assert api.call('status')['maintenanceRestorePending']
assert job('keep',confirmed=True)['restored'];assert not api.call('status')['pendingDeadline']
assert secret not in (common.ADMIN/'web/state.json').read_text()
assert common.run('systemctl','is-active','fibernet-maintenance').strip()=='active'
report={'dashboardCandidateUpdate':True,'signedReleaseCheck':True,'encryptedBackupDownload':True,'stagedRestoreApplyKeep':True,'helperSurvivedDashboardRestart':True,'passphraseNotPersisted':True}
pathlib.Path('/home/fiberqa/maintenance-report.json').write_text(json.dumps(report));print('DASHBOARD_MAINTENANCE_PASSED',flush=True)
'''
 compile(code,'maintenance-check.py','exec')
 p=remote('cat > /home/fiberqa/maintenance-check.py',input=code,timeout=30);p.check_returncode()
 wrapper='#!/bin/sh\npython3 /home/fiberqa/maintenance-check.py > /home/fiberqa/maintenance-check.log 2>&1\nprintf "%s\\n" "$?" > /home/fiberqa/maintenance-check.exit\n'
 p=remote('cat > /home/fiberqa/run-maintenance-check.sh',input=wrapper,timeout=30);p.check_returncode()
 p=remote("sudo sh -c 'nohup sh /home/fiberqa/run-maintenance-check.sh > /dev/null 2>&1 < /dev/null &'",timeout=15);p.check_returncode()
 import time
 deadline=time.monotonic()+420
 while time.monotonic()<deadline:
  try:
   p=remote('test -f /home/fiberqa/maintenance-report.json',timeout=10)
   if p.returncode==0:break
   finished=remote('test -f /home/fiberqa/maintenance-check.exit && cat /home/fiberqa/maintenance-check.exit',timeout=10)
   if finished.returncode==0 and finished.stdout.strip()!='0':
    failure=remote('cat /home/fiberqa/maintenance-check.log',timeout=20);print(failure.stdout);raise RuntimeError('Guest maintenance check failed')
  except subprocess.TimeoutExpired:pass
  time.sleep(5)
 else:
  p=remote('cat /home/fiberqa/maintenance-check.log',timeout=20);print(p.stdout);raise RuntimeError('Dashboard maintenance integration failed')
 p=remote('cat /home/fiberqa/maintenance-check.log',timeout=20);(logs/'maintenance-check.log').write_text(p.stdout)
 return json.loads(remote('cat /home/fiberqa/maintenance-report.json',timeout=20).stdout)

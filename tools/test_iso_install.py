"""Install the published ISO onto a disposable QEMU/KVM disk and test first boot."""
import functools,http.server,json,os,pathlib,secrets,shlex,signal,subprocess,threading,time
import yaml
ROOT=pathlib.Path(__file__).resolve().parents[1]

def run(*args,**kw):
 return subprocess.run(list(map(str,args)),check=True,text=True,capture_output=True,**kw).stdout

def main():
 if not os.access('/dev/kvm',os.R_OK|os.W_OK):raise RuntimeError('This isolated CI runner needs accessible /dev/kvm')
 qa=ROOT/'iso-qa';qa.mkdir();seed=qa/'seed';seed.mkdir();logs=qa/'logs';logs.mkdir()
 image=qa/'fibernet.iso';source=ROOT/'transport'
 run('openssl','pkeyutl','-verify','-pubin','-inkey',ROOT/'keys/release-public.pem','-rawin','-in',source/'fibernet-router-1.0.0-amd64.iso.parts.json','-sigfile',source/'fibernet-router-1.0.0-amd64.iso.parts.json.sig')
 run('python3',ROOT/'tools/join_iso.py',source/'fibernet-router-1.0.0-amd64.iso.parts.json','--output',image)
 for name in ['vmlinuz','initrd']:
  run('xorriso','-osirrox','on','-indev',image,'-extract','/casper/'+name,qa/name)
 run('xorriso','-osirrox','on','-indev',image,'-extract','/nocloud/user-data',qa/'release-user-data')
 run('ssh-keygen','-q','-t','ed25519','-N','','-f',qa/'ssh-key')
 doc=yaml.safe_load((qa/'release-user-data').read_text());a=doc['autoinstall'];original_late=a['late-commands'][:]
 a.pop('interactive-sections',None);a.update({'identity':{'hostname':'fibernet-iso-qa','username':'fiberqa','password':'!'},'keyboard':{'layout':'us'},'storage':{'layout':{'name':'direct'}},'network':{'version':2,'ethernets':{'qa':{'match':{'name':'e*'},'dhcp4':True}}},'ssh':{'install-server':True,'allow-pw':False,'authorized-keys':[(qa/'ssh-key.pub').read_text().strip()]},'shutdown':'poweroff','updates':'security'})
 a['late-commands']=original_late+["printf 'fiberqa ALL=(ALL) NOPASSWD:ALL\\n' > /target/etc/sudoers.d/fiberqa-test",'chmod 0440 /target/etc/sudoers.d/fiberqa-test','touch /target/var/lib/fibernet-iso-install-complete']
 (seed/'user-data').write_text('#cloud-config\n'+yaml.safe_dump(doc,sort_keys=False));(seed/'meta-data').write_text('instance-id: fibernet-iso-disposable-qa\n')
 server=http.server.ThreadingHTTPServer(('127.0.0.1',8800),functools.partial(http.server.SimpleHTTPRequestHandler,directory=str(seed)))
 threading.Thread(target=server.serve_forever,daemon=True).start()
 disk=qa/'disk.qcow2';run('qemu-img','create','-f','qcow2',disk,'24G')
 base=['qemu-system-x86_64','-enable-kvm','-cpu','host','-machine','q35','-smp','2','-m','4096','-display','none','-monitor','none','-no-reboot','-drive','file='+str(disk)+',if=virtio,format=qcow2','-netdev','user,id=qa,hostfwd=tcp:127.0.0.1:22991-:22','-device','virtio-net-pci,netdev=qa,romfile=']
 process=None
 def start(args,log):
  return subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
 def wait_exit(p,seconds):
  deadline=time.monotonic()+seconds
  while time.monotonic()<deadline:
   if p.poll()is not None:
    if p.returncode:raise RuntimeError('QEMU exited with '+str(p.returncode))
    return
   time.sleep(5)
  raise TimeoutError('Disposable ISO installation timed out')
 ssh=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=5','-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(qa/'known_hosts'),'-i',str(qa/'ssh-key'),'-p','22991','fiberqa@127.0.0.1']
 def remote(command,**kw):return subprocess.run(ssh+[command],text=True,capture_output=True,**kw)
 def wait_ssh():
  deadline=time.monotonic()+300
  while time.monotonic()<deadline:
   p=remote('true',timeout=10)
   if p.returncode==0:return
   if process.poll()is not None:raise RuntimeError('Guest stopped before SSH was ready')
   time.sleep(5)
  raise TimeoutError('Installed guest SSH was not reachable')
 try:
  with (logs/'install-serial.log').open('w')as serial:
   process=start(base+['-serial','stdio','-drive','file='+str(image)+',media=cdrom,readonly=on','-kernel',str(qa/'vmlinuz'),'-initrd',str(qa/'initrd'),'-append','autoinstall ip=dhcp ds=nocloud-net;s=http://10.0.2.2:8800/ console=ttyS0,115200n8 ---'],serial)
   print('Installing exact published ISO; only a disposable 24 GiB qcow2 disk is exposed.',flush=True);wait_exit(process,1200)
  print('Installer powered off; booting installed disk without ISO or seed.',flush=True)
  with (logs/'boot-serial.log').open('w')as serial:
   process=start(base+['-serial','stdio'],serial);wait_ssh()
   code=r'''import pathlib,sys,json,secrets,time
assert pathlib.Path('/var/lib/fibernet-iso-install-complete').exists()
sys.path.insert(0,'/usr/local/lib/fibernet-router')
import common,setup
password=secrets.token_urlsafe(24);answers=iter(['1','10.0.2.15/24','10.0.2.2','1.1.1.1 8.8.8.8','SETUP'])
setup.text=lambda *args:next(answers);setup.getpass.getpass=lambda *args:password
setup.setup()
for attempt in range(60):
 try:common.API().call('config');break
 except Exception:time.sleep(1)
assert common.API().call('config')['managementAddress']['cidr']=='10.0.2.15/24'
for name in ['vrf','ifb','sch_htb','sch_fq_codel','sch_cake']:common.run('modprobe',name)
assert common.run('systemctl','is-active','natdeck','natdeck-restore','natdeck-tuning','frr').split()==['active']*4
assert common.run('dpkg-query','-W','-f=${Version}','fibernet-router')=='1.0.0'
assert common.digest(common.BINARY)=='b9ac1cac0b42c7d66adbd40159f6a034750abc1227f05331b35003ad41c502d3'
report={'isoDiskInstallation':True,'firstBootSetup':True,'dashboardAuthenticated':True,'allRoutingAndQoSModulesLoaded':True,'packageVersion':'1.0.0','productionRouterTouched':False}
pathlib.Path('/var/lib/fibernet-router/iso-qa-report.json').write_text(json.dumps(report,indent=2))
print('ISO_FIRST_BOOT_PASSED',flush=True)
'''
   p=remote('cat > /home/fiberqa/check.py',input=code,timeout=30);p.check_returncode()
   p=remote('sudo sh -c '+shlex.quote('nohup python3 /home/fiberqa/check.py > /home/fiberqa/setup.log 2>&1 < /dev/null &'),timeout=15);p.check_returncode()
   deadline=time.monotonic()+300
   while time.monotonic()<deadline:
    p=remote('sudo test -f /var/lib/fibernet-router/iso-qa-report.json',timeout=10)
    if p.returncode==0:break
    time.sleep(5)
   else:
    p=remote('cat /home/fiberqa/setup.log',timeout=15);print(p.stdout);raise RuntimeError('First-boot checks failed')
   p=remote('cat /home/fiberqa/setup.log',timeout=15);(logs/'first-setup.log').write_text(p.stdout)
   report=json.loads(remote('sudo cat /var/lib/fibernet-router/iso-qa-report.json',timeout=15).stdout)
   if (ROOT/'candidate-router').exists():
    from test_dashboard_maintenance import test_dashboard
    report['maintenanceDashboard']=test_dashboard(qa,remote,logs)
   remote('sudo poweroff',timeout=15);wait_exit(process,60)
   process=start(base+['-serial','stdio'],serial);wait_ssh()
   code='import sys;sys.path.insert(0,"/usr/local/lib/fibernet-router");import common;assert common.API().call("config");assert common.run("systemctl","is-active","natdeck","frr").split()==["active"]*2;common.run("modprobe","vrf");print("REBOOT_PASSED")'
   deadline=time.monotonic()+180
   while time.monotonic()<deadline:
    p=remote('sudo python3 -',input=code,timeout=50)
    if p.returncode==0:break
    time.sleep(5)
   else:raise RuntimeError('Dashboard failed after installed-system reboot: '+p.stderr)
   report['rebootPersistence']=True;report['isoSHA256']=json.loads((source/'fibernet-router-1.0.0-amd64.iso.parts.json').read_text())['sha256']
   (logs/'iso-install-validation.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2),flush=True)
 finally:
  server.shutdown()
  if process and process.poll()is None:
   process.terminate()
   try:process.wait(timeout=20)
   except subprocess.TimeoutExpired:process.kill();process.wait()
if __name__=='__main__':main()

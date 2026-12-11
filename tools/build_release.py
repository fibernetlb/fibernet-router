"""Create a Debian maintenance package and signed application release."""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, tempfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
DEPS=['frr','frr-pythontools','nftables','iproute2','conntrack','tcpdump','ethtool','openssl','python3',
      'python3-cryptography','python3-yaml','iputils-ping','ca-certificates','curl','openssh-server','libcap2-bin']

def run(*args):subprocess.run(list(map(str,args)),check=True)
def sha(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def put(path,data,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(data.encode()if isinstance(data,str)else data);path.chmod(mode)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--binary',required=True)
    p.add_argument('--output',required=True);p.add_argument('--version',default='1.0.1');p.add_argument('--key',required=True)
    args=p.parse_args();out=pathlib.Path(args.output).resolve();out.mkdir(parents=True,exist_ok=True)
    binary=pathlib.Path(args.binary).resolve();version=args.version.lstrip('v')
    import re
    if not re.fullmatch(r'\d+\.\d+\.\d+',version):raise ValueError('Use a stable semantic version')
    name='fibernet-router-linux-amd64';shutil.copy2(binary,out/name);(out/name).chmod(0o755)
    with tempfile.TemporaryDirectory(prefix='fibernet-deb-')as temp:
        stage=pathlib.Path(temp)
        put(stage/'DEBIAN/control','Package: fibernet-router\nVersion: '+version+'\nArchitecture: amd64\nMaintainer: FIBER net lb <fibernetlb@users.noreply.github.com>\nDepends: '+', '.join(DEPS)+'\nSection: net\nPriority: optional\nDescription: FIBER net lb kernel router dashboard and signed maintenance tools\n')
        put(stage/'usr/local/sbin/natdeck',binary.read_bytes(),0o755)
        for script in ['common.py','setup.py','config.py','update.py','maintenance_service.py']:
            put(stage/'usr/local/lib/fibernet-router'/script,(ROOT/'tools'/script).read_bytes())
        for command,module in [('fibernet-setup','setup'),('fibernet-config','config'),('fibernet-update','update')]:
            put(stage/'usr/local/sbin'/command,'#!/bin/sh\nexec /usr/bin/python3 /usr/local/lib/fibernet-router/'+module+'.py "$@"\n',0o755)
        put(stage/'usr/local/libexec/natdeck-tuning.py',(ROOT/'packaging/natdeck-tuning.py').read_bytes(),0o700)
        for unit in ['natdeck.service','natdeck-tuning.service','fibernet-maintenance.service']:
            put(stage/'etc/systemd/system'/unit,(ROOT/'packaging'/unit).read_bytes())
        for unit in ['natdeck-guard.service','natdeck-restore.service']:
            text=(ROOT/'router/deploy'/unit).read_text()
            text=text.replace('[Unit]\n','[Unit]\nConditionPathExists=/var/lib/natdeck/config.json\n',1)
            put(stage/'etc/systemd/system'/unit,text)
        # Management networking can start even when restoring a bad routing file
        # fails. The dashboard also starts independently to allow its repair.
        put(stage/'etc/systemd/system/systemd-networkd.service.d/fibernet-guards.conf',
            '[Unit]\nWants=natdeck-guard.service\nAfter=natdeck-guard.service\n')
        put(stage/'etc/systemd/system/frr.service.d/fibernet-guards.conf',
            '[Unit]\nWants=natdeck-guard.service\nAfter=natdeck-guard.service\n')
        put(stage/'etc/fibernet-router/update.json',(ROOT/'packaging/update.json').read_bytes())
        put(stage/'usr/share/fibernet-router/release-public.pem',(ROOT/'keys/release-public.pem').read_bytes())
        put(stage/'usr/share/doc/fibernet-router/THIRD-PARTY-NOTICES.txt',(ROOT/'THIRD-PARTY-NOTICES.txt').read_bytes())
        put(stage/'usr/share/fibernet-router/release.json',json.dumps({'version':version,'sha256':sha(binary)}))
        put(stage/'etc/motd.d/90-fibernet-router','FIBER net lb router\nFirst boot: sudo fibernet-setup\nUpdates: sudo fibernet-update check\nEncrypted backup: sudo fibernet-config backup --output router.fnbak\n')
        put(stage/'DEBIAN/postinst','''#!/bin/sh
set -eu
install -d -m 0700 /var/lib/natdeck /var/lib/fibernet-router /etc/natdeck
if [ ! -f /var/lib/fibernet-router/release.json ]; then
  install -m 0600 /usr/share/fibernet-router/release.json /var/lib/fibernet-router/release.json
fi
if [ ! -f /var/lib/natdeck/config.json ]; then
  sed -i 's/^bgpd=.*/bgpd=yes/' /etc/frr/daemons
  if ! grep -q '^! Managed by Natdeck' /etc/frr/frr.conf; then
    printf '! Managed by Natdeck\nfrr defaults traditional\nhostname fibernet-router\nservice integrated-vtysh-config\n' > /etc/frr/frr.conf
    chown frr:frr /etc/frr/frr.conf
    chmod 0640 /etc/frr/frr.conf
  fi
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
printf '\nFIBER net lb installed. Run sudo fibernet-setup from the new machine console.\n'
''',0o755)
        # Only package-owned scripts/binaries are shipped, never runtime state.
        deb=out/('fibernet-router_'+version+'_amd64.deb')
        run('dpkg-deb','--root-owner-group','--build',stage,deb)
    manifest={'product':'fibernet-router','format':1,'version':version,'ubuntu':'24.04',
        'configSchema':1,'minimumUpdater':2,'assets':{'linux-amd64':{
            'filename':name,'size':(out/name).stat().st_size,'sha256':sha(out/name)}},
        'package':{'filename':deb.name,'size':deb.stat().st_size,'sha256':sha(deb)}}
    put(out/'manifest.json',json.dumps(manifest,sort_keys=True,separators=(',',':'))+'\n')
    if args.key!='UNSIGNED':
        run('openssl','pkeyutl','-sign','-inkey',args.key,'-rawin','-in',out/'manifest.json','-out',out/'manifest.sig')
    shutil.copy2(ROOT/'keys/release-public.pem',out/'release-public.pem')
    print(json.dumps({'version':version,'binarySHA256':sha(out/name),'packageSHA256':sha(deb)},indent=2))

if __name__=='__main__':main()

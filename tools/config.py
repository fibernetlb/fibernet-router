"""Encrypted router configuration backup, staged restore and Apply/Keep."""
import argparse, base64, datetime, getpass, json, os, pathlib, re, secrets, sys, zlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from common import ADMIN, STATE, SETTINGS, API, RestartGuard, atomic, json_write, quic_snapshot, quic_preserve, run

MAGIC=b'FIBERNET-BACKUP\x00\x01'
MAX=64*1024*1024

def derive(password,salt):
    return Scrypt(salt=salt,length=32,n=32768,r=8,p=1).derive(password.encode())

def encrypt(document,password):
    if len(password)<12:raise ValueError('Use a backup passphrase with at least 12 characters')
    raw=json.dumps(document,separators=(',',':')).encode()
    if len(raw)>MAX:raise ValueError('Settings backup exceeds 64 MiB')
    salt=secrets.token_bytes(16);nonce=secrets.token_bytes(12)
    return MAGIC+salt+nonce+AESGCM(derive(password,salt)).encrypt(nonce,zlib.compress(raw),MAGIC)

def decrypt(data,password):
    if len(data)>MAX or not data.startswith(MAGIC) or len(data)<len(MAGIC)+44:
        raise ValueError('Invalid or oversized backup')
    start=len(MAGIC);salt=data[start:start+16];nonce=data[start+16:start+28]
    try:
        zipped=AESGCM(derive(password,salt)).decrypt(nonce,data[start+28:],MAGIC)
        d=zlib.decompressobj();raw=d.decompress(zipped,MAX+1)
        if len(raw)>MAX or not d.eof or d.unconsumed_tail:raise ValueError('Backup is too large')
        doc=json.loads(raw)
    except Exception:raise ValueError('Backup passphrase is incorrect or the file was changed') from None
    if doc.get('product')!='fibernet-router' or doc.get('format')!=1:raise ValueError('Unsupported backup format')
    files=doc.get('files')
    if not isinstance(files,dict) or 'config.json'not in files or any(k not in SETTINGS for k in files):
        raise ValueError('Backup contains unsupported files')
    for name,value in files.items():
        raw=base64.b64decode(value,validate=True)
        if len(raw)>MAX:raise ValueError('Backup file is too large')
        json.loads(raw)
    return doc

def backup(output,password,state=STATE):
    state=pathlib.Path(state)
    if (state/'pending.json').exists():raise ValueError('Keep or roll back pending network changes first')
    files={}
    for name in SETTINGS:
        p=state/name
        if p.exists():
            if p.is_symlink() or not p.is_file():raise ValueError('Unexpected settings path: '+name)
            raw=p.read_bytes();json.loads(raw);files[name]=base64.b64encode(raw).decode()
    if 'config.json'not in files:raise ValueError('Router settings are missing')
    doc={'product':'fibernet-router','format':1,'created':datetime.datetime.now(datetime.timezone.utc).isoformat(),'files':files}
    atomic(output,encrypt(doc,password))
    return {'backup':str(output),'encrypted':True,'files':list(files),'containsPrivateRouterSettings':True,
            'operatingSystemAccountsAndTLSKeysIncluded':False}

def replace_interfaces(value,mapping):
    if isinstance(value,str):return mapping.get(value,value)
    if isinstance(value,list):return [replace_interfaces(v,mapping) for v in value]
    if isinstance(value,dict):return {k:replace_interfaces(v,mapping) for k,v in value.items()}
    return value

def stage(file,password,mapping,admin=ADMIN,state=STATE):
    file=pathlib.Path(file)
    if file.stat().st_size>MAX:raise ValueError('Backup exceeds the safe size limit')
    doc=decrypt(file.read_bytes(),password);files={}
    for name,raw in doc['files'].items():files[name]=replace_interfaces(json.loads(base64.b64decode(raw)),mapping)
    target=json.loads((pathlib.Path(state)/'config.json').read_text())
    candidate=files['config.json']
    # Keep the new machine's management reachability and main host default.
    for key in ['managementAddress','routerDefaultRoute']:
        if key in target:candidate[key]=target[key]
        else:candidate.pop(key,None)
    disabled=0
    netwatch=files.get('netwatch.json')
    if netwatch is not None:
        # Netwatch storage format is a list of monitor configurations.
        if not isinstance(netwatch,list):raise ValueError('Unsupported Netwatch storage format')
        for monitor in netwatch:
            if not monitor.get('disabled'):disabled+=1
            monitor['disabled']=True
    ident=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(4)
    directory=pathlib.Path(admin)/'restore-staged'/ident;directory.mkdir(mode=0o700,parents=True)
    for name,value in files.items():json_write(directory/name,value)
    json_write(directory/'restore-info.json',{'id':ident,'files':list(files),'sourceCreated':doc.get('created'),
        'interfaceMap':mapping,'netwatchMonitorsDisabled':disabled,'managementSettingsPreserved':True})
    return {'stage':ident,'directory':str(directory),'activated':False,'files':list(files),
        'netwatchMonitorsDisabled':disabled,'managementSettingsPreserved':True,
        'next':'Review the staged settings, then use restore-apply followed by restore-keep after testing connectivity.'}

def staged(ident):
    if not re.fullmatch(r'\d{8}T\d{6}Z-[a-f0-9]{8}',ident):raise ValueError('Invalid restore stage ID')
    directory=ADMIN/'restore-staged'/ident
    if directory.is_symlink() or not directory.is_dir():raise ValueError('Restore stage is missing')
    return directory

def apply_stage(ident):
    if (STATE/'pending.json').exists():raise ValueError('Keep or roll back existing pending changes first')
    directory=staged(ident);config=json.loads((directory/'config.json').read_text())
    api=API();api.call('config');revision=api.revision
    plan=api.call('plan',config,revision)
    api.call('apply',config,revision)
    json_write(ADMIN/'restore-pending.json',{'stage':ident})
    return {'stage':ident,'provisional':True,'steps':len(plan.get('steps')or []),
        'next':'Test Internet and dashboard access, then run sudo fibernet-config restore-keep within the dashboard rollback window. Otherwise the network changes roll back.'}

def keep_stage():
    pending=json.loads((ADMIN/'restore-pending.json').read_text());directory=staged(pending['stage'])
    api=API();status=api.call('status')
    if not status.get('pendingDeadline'):raise ValueError('Restore window expired or changes were already rolled back; auxiliary settings were not changed')
    api.call('confirm',{})
    info=json.loads((directory/'restore-info.json').read_text())
    backup_dir=pathlib.Path('/var/backups/natdeck')/('restore-'+pending['stage']);backup_dir.mkdir(mode=0o700,parents=True)
    existing={};saved=quic_snapshot();import time,shutil
    started=time.monotonic();guard=RestartGuard(api)
    try:
        guard.checkpoint();run('systemctl','stop','natdeck')
        for name in info['files']:
            if name=='config.json':continue
            path=STATE/name;existing[name]=path.read_bytes() if path.exists() else None
            if existing[name]is not None:atomic(backup_dir/name,existing[name])
            atomic(path,(directory/name).read_bytes())
        # Restored monitors are disabled, so no original scripts execute here.
        run('systemctl','start','natdeck');api.wait();quic_preserve(saved,started)
    except Exception:
        run('systemctl','stop','natdeck')
        for name,data in existing.items():
            if data is None:(STATE/name).unlink(missing_ok=True)
            else:atomic(STATE/name,data)
        guard.checkpoint();run('systemctl','start','natdeck');api.wait();raise
    finally:guard.close()
    (ADMIN/'restore-pending.json').unlink(missing_ok=True)
    return {'restored':True,'stage':pending['stage'],'netwatchMonitorsDisabled':info['netwatchMonitorsDisabled'],
            'note':'Review restored QoS and enable Netwatch monitors individually after checking their scripts and targets.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('backup');b.add_argument('--output',required=True)
    s=sub.add_parser('restore-stage');s.add_argument('--file',required=True);s.add_argument('--map',action='append',default=[])
    a=sub.add_parser('restore-apply');a.add_argument('stage')
    sub.add_parser('restore-keep')
    args=p.parse_args()
    try:
        if os.geteuid()!=0:raise ValueError('Run router configuration maintenance with sudo')
        if args.action=='backup':
            password=getpass.getpass('New backup passphrase: ')
            if password!=getpass.getpass('Repeat passphrase: '):raise ValueError('Passphrases do not match')
            result=backup(pathlib.Path(args.output),password)
        elif args.action=='restore-stage':
            mapping={}
            for pair in args.map:
                old,new=pair.split('=',1)
                if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',old)or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',new):raise ValueError('Invalid interface mapping')
                mapping[old]=new
            result=stage(args.file,getpass.getpass('Backup passphrase: '),mapping)
        elif args.action=='restore-apply':result=apply_stage(args.stage)
        else:result=keep_stage()
        print(json.dumps(result,indent=2));return 0
    except Exception as e:print(json.dumps({'error':str(e)}),file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())

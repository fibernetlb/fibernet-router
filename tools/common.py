"""Local-only router maintenance primitives. No shell interpolation."""
import contextlib, hashlib, http.cookiejar, json, os, pathlib, shlex, shutil
import ssl, subprocess, tempfile, time, urllib.request

STATE = pathlib.Path('/var/lib/natdeck')
ADMIN = pathlib.Path('/var/lib/fibernet-router')
BINARY = pathlib.Path('/usr/local/sbin/natdeck')
SETTINGS = ('config.json','netwatch.json','qos-smart.json','qos-smart-profiles.json',
            'qos-profile.json','qos-traffic-rules.json','asn-scheduler.json','graphs.json',
            'tuning/config.json')

def run(*args, input=None, timeout=30):
    p = subprocess.run(list(map(str,args)), input=input, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if p.returncode:
        raise RuntimeError('%s failed: %s' % (args[0], p.stderr[-1000:].strip()))
    return p.stdout

def digest(path):
    h=hashlib.sha256()
    with pathlib.Path(path).open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()

def atomic(path, data, mode=0o600):
    path=pathlib.Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.'+path.name+'.',dir=path.parent)
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
        d=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.exists(name):os.unlink(name)

def json_write(path,value):atomic(path,json.dumps(value,indent=2).encode())

def environment(path='/etc/natdeck/environment'):
    result={}
    for line in pathlib.Path(path).read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):continue
        words=shlex.split(line,comments=True)
        if len(words)==1 and '=' in words[0]:
            key,value=words[0].split('=',1);result[key]=value
    return result

class API:
    def __init__(self):
        self.base='https://127.0.0.1:9443'
        self.client=urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile='/etc/natdeck/tls/server.crt')),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        env=environment();self.call('login',{'token':env.get('NATDECK_PASSWORD',env.get('NATDECK_TOKEN',''))})

    def call(self,path,body=None,revision=None):
        headers={'Content-Type':'application/json','Origin':self.base}
        if revision:headers['If-Match']='"'+revision.strip('"')+'"'
        req=urllib.request.Request(self.base+'/api/'+path,
            data=None if body is None else json.dumps(body).encode(),headers=headers)
        with self.client.open(req,timeout=40) as r:
            value=json.load(r)
            self.revision=r.headers.get('X-Natdeck-Config-Revision','')
            return value

    def wait(self):
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            try:return self.call('config')
            except Exception:time.sleep(.3)
        raise RuntimeError('Dashboard did not become healthy within 45 seconds')

def native_state():
    tables=json.loads(run('nft','-j','list','tables'))['nftables']
    names={(v['table']['family'],v['table']['name']) for v in tables if 'table' in v}
    return {f+'/'+t:run('nft','-s','-t','list','table',f,t)
            for f,t in [('ip','natdeck_snat'),('ip','natdeck_dnat'),('inet','fiber_qos_smart')]
            if (f,t) in names}

def settings_hashes():
    paths=[STATE/n for n in SETTINGS]+[pathlib.Path('/etc/frr/frr.conf')]
    paths+=list(pathlib.Path('/etc/netplan').glob('*.yaml'))
    return {str(p):digest(p) for p in paths if p.is_file() and not p.is_symlink()}

class RestartGuard:
    """Resume Netwatch states instead of replaying initial Up/Down scripts."""
    def __init__(self,api):
        self.api=api;self.view=api.call('tools/netwatch')
        if self.view.get('storageError'):raise RuntimeError('Netwatch storage must be repaired first')
        for row in self.view['monitors']:
            if not row['config'].get('disabled'):
                if row['status']['state'] not in ('up','down') or row['status'].get('runningScript'):
                    raise RuntimeError('Wait until Netwatch is stable and idle')
        self.resume=STATE/'release-update-resume.json'
        self.override=pathlib.Path('/run/systemd/system/natdeck.service.d/98-release-resume.conf')
        if self.override.exists():raise RuntimeError('Another guarded restart is in progress')

    def checkpoint(self):
        json_write(self.resume,{'created':int(time.time()),'monitors':[
            {'config':r['config'],'state':r['status']['state']} for r in self.view['monitors']]})
        atomic(self.override,('[Service]\nEnvironment=NATDECK_NETWATCH_RESUME='+str(self.resume)+'\n').encode(),0o644)
        run('systemctl','daemon-reload')

    def verify(self):
        after=self.api.call('tools/netwatch')
        if after.get('storageError') or [r['config'] for r in after['monitors']] != [r['config'] for r in self.view['monitors']]:
            raise RuntimeError('Netwatch settings changed during restart')
        if any(e.get('initial') for r in after['monitors'] for e in r['status'].get('events',[])):
            raise RuntimeError('Unexpected initial Netwatch event')

    def close(self):
        if self.override.exists():self.override.unlink();run('systemctl','daemon-reload')
        self.resume.unlink(missing_ok=True)

QUIC_NAMES={'quic_udp','quic_tcp','quic_learned','quic_syn','quic_synack'}
def quic_snapshot():
    try:doc=json.loads(run('nft','-j','list','table','inet','natdeck_guard'))
    except RuntimeError:return {}
    return {x['set']['name']:x['set'] for x in doc['nftables'] if 'set' in x and x['set']['name'] in QUIC_NAMES}

def quic_elements(s):
    import ipaddress
    rows=[]
    for item in s.get('elem',[]):
        value=item.get('elem',item);key=value.get('val',value).get('concat',[])
        if len(key) not in (2,3):continue
        ipaddress.IPv4Address(key[0]);ipaddress.IPv4Address(key[1])
        if len(key)==3 and not 0<=int(key[2])<=65535:continue
        rows.append((tuple(map(str,key)),int(value.get('expires',0))))
    return rows

def quic_preserve(saved,started):
    import math
    if not saved:return
    observer=run('nft','-s','list','chain','inet','natdeck_guard','observe_quic')
    run('nft','flush','chain','inet','natdeck_guard','observe_quic')
    try:
        live=quic_snapshot()
        for name,old in saved.items():
            existing={key for key,_ in quic_elements(live.get(name,{}))}
            capacity=max(0,int(old.get('size',4096))-len(existing))
            rows=[(key,expiry) for key,expiry in quic_elements(old) if key not in existing][:capacity]
            for offset in range(0,len(rows),128):
                elapsed=math.ceil(time.monotonic()-started)
                items=[' . '.join(key)+' timeout '+str(expiry-elapsed)+'s' for key,expiry in rows[offset:offset+128] if expiry>elapsed+1]
                if items:run('nft','-f','-',input='add element inet natdeck_guard '+name+' { '+', '.join(items)+' }\n')
    finally:run('nft','-f','-',input=observer)

def guarded_binary_replace(candidate,backup,lock_directory='/run/fibernet-router'):
    import fcntl
    lockdir=pathlib.Path(lock_directory);lockdir.mkdir(mode=0o700,exist_ok=True)
    with (lockdir/'maintenance.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if (STATE/'pending.json').exists():raise RuntimeError('Keep or roll back pending network changes first')
        api=API();api.call('config')
        old_plan=run(BINARY,'-render',STATE/'config.json',timeout=60)
        new_plan=run(candidate,'-render',STATE/'config.json',timeout=60)
        if old_plan!=new_plan:raise RuntimeError('Release changes this router network plan; explicit migration is required')
        protected=settings_hashes();native=native_state();rules=run('ip','-j','-4','rule','show')
        services=run('systemctl','show','frr','systemd-networkd','-p','Id','-p','MainPID')
        backup=pathlib.Path(backup);backup.mkdir(mode=0o700,parents=True)
        shutil.copy2(BINARY,backup/'natdeck.previous')
        for i,path in enumerate(protected):shutil.copy2(path,backup/(str(i)+'-'+pathlib.Path(path).name))
        guard=RestartGuard(api);saved=quic_snapshot();started=time.monotonic();stopped=False;replaced=False
        try:
            guard.checkpoint();stopped=True;run('systemctl','stop','natdeck')
            if (STATE/'pending.json').exists() or settings_hashes()!=protected:raise RuntimeError('Settings changed while preparing the update')
            replaced=True;atomic(BINARY,pathlib.Path(candidate).read_bytes(),0o755)
            run('systemctl','start','natdeck');stopped=False;api.wait();quic_preserve(saved,started);guard.verify()
            if settings_hashes()!=protected or native_state()!=native:raise RuntimeError('Router settings or NAT/QoS changed during update')
            if run('ip','-j','-4','rule','show')!=rules or run('systemctl','show','frr','systemd-networkd','-p','Id','-p','MainPID')!=services:
                raise RuntimeError('Routing or network-service identity changed during update')
        except Exception:
            # Resume bookkeeping or a stop timeout must not prevent restoring
            # the previous executable and attempting its restart.
            try:guard.checkpoint()
            finally:
                try:
                    if replaced:
                        try:run('systemctl','stop','natdeck')
                        finally:atomic(BINARY,(backup/'natdeck.previous').read_bytes(),0o755)
                finally:
                    if stopped or replaced:run('systemctl','start','natdeck');api.wait();quic_preserve(saved,started)
            raise
        finally:guard.close()
        return {'verified':True,'backup':str(backup),'connectionsReset':0}

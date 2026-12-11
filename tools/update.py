"""Signed, manually approved application updates from GitHub Releases."""
import argparse, datetime, hashlib, json, os, pathlib, platform, re, shutil
import sys, tempfile, urllib.error, urllib.parse, urllib.request
from common import ADMIN, BINARY, atomic, digest, guarded_binary_replace, json_write, run

VERSION='1.0.0'
UPDATER_FORMAT=2
CONFIG=pathlib.Path('/etc/fibernet-router/update.json')
PUBLIC_KEY=pathlib.Path('/usr/share/fibernet-router/release-public.pem')
MAX_BINARY=128*1024*1024

def version(value):
    m=re.fullmatch(r'v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)',value)
    if not m:raise ValueError('Use a stable version such as v1.0.1')
    return tuple(map(int,m.groups()))

class Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        url=urllib.parse.urlparse(newurl)
        if url.scheme!='https' or url.hostname not in {
            'github.com','api.github.com','objects.githubusercontent.com','release-assets.githubusercontent.com'}:
            raise ValueError('Release download redirected outside GitHub')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def download(url,path,limit):
    parsed=urllib.parse.urlparse(url)
    if parsed.scheme!='https' or parsed.hostname not in {'github.com','api.github.com'}:
        raise ValueError('Release download must start at GitHub over HTTPS')
    request=urllib.request.Request(url,headers={'User-Agent':'FIBER-net-lb-router/'+VERSION,'Accept':'application/vnd.github+json'})
    opener=urllib.request.build_opener(Redirects())
    count=0
    with opener.open(request,timeout=30) as r,pathlib.Path(path).open('wb') as f:
        while True:
            data=r.read(1024*1024)
            if not data:break
            count+=len(data)
            if count>limit:raise ValueError('Release download exceeds its safe size limit')
            f.write(data)
    return count

def validate_manifest(doc,tag):
    if not isinstance(doc,dict) or doc.get('product')!='fibernet-router' or doc.get('format')!=1:
        raise ValueError('Unsupported release manifest')
    if version(doc.get('version',''))!=version(tag):raise ValueError('Release tag and signed version differ')
    if doc.get('ubuntu')!='24.04' or doc.get('configSchema')!=1:
        raise ValueError('This release requires a different operating system or configuration migration')
    if doc.get('minimumUpdater',1)>UPDATER_FORMAT:raise ValueError('Install the newer maintenance support required by this release before updating the application')
    asset=doc.get('assets',{}).get('linux-amd64',{})
    if not re.fullmatch(r'[a-zA-Z0-9._-]+',asset.get('filename','')):
        raise ValueError('Invalid binary asset name')
    if not re.fullmatch(r'[a-f0-9]{64}',asset.get('sha256','')):
        raise ValueError('Invalid binary checksum')
    if type(asset.get('size')) is not int or not 1<=asset['size']<=MAX_BINARY:
        raise ValueError('Invalid binary size')
    return asset

def verify_signature(manifest,signature,key):
    if pathlib.Path(signature).stat().st_size!=64:raise ValueError('Invalid Ed25519 signature size')
    run('openssl','pkeyutl','-verify','-pubin','-inkey',key,'-rawin',
        '-in',manifest,'-sigfile',signature)

def release(tag=None,fetch=download,key=PUBLIC_KEY,config=CONFIG):
    cfg=json.loads(pathlib.Path(config).read_text())
    owner,repo=cfg['owner'],cfg['repository']
    if not all(re.fullmatch(r'[A-Za-z0-9_.-]+',v) for v in [owner,repo]):
        raise ValueError('Invalid GitHub owner or repository')
    if tag:version(tag)
    endpoint='https://api.github.com/repos/'+owner+'/'+repo+'/releases/'+('tags/'+tag if tag else 'latest')
    with tempfile.TemporaryDirectory(prefix='fibernet-check-') as td:
        td=pathlib.Path(td);fetch(endpoint,td/'release.json',1<<20)
        info=json.loads((td/'release.json').read_text())
        if info.get('draft') or info.get('prerelease'):raise ValueError('Only published stable releases are accepted')
        tag=info.get('tag_name','');version(tag)
        base='https://github.com/'+owner+'/'+repo+'/releases/download/'+tag+'/'
        assets={a['name']:a for a in info.get('assets',[])}
        for name in ['manifest.json','manifest.sig']:
            if assets.get(name,{}).get('browser_download_url')!=base+name:
                raise ValueError('Missing signed release metadata: '+name)
        fetch(base+'manifest.json',td/'manifest.json',1<<20)
        fetch(base+'manifest.sig',td/'manifest.sig',1024)
        verify_signature(td/'manifest.json',td/'manifest.sig',key)
        doc=json.loads((td/'manifest.json').read_text());asset=validate_manifest(doc,tag)
        if assets.get(asset['filename'],{}).get('browser_download_url')!=base+asset['filename']:
            raise ValueError('Signed binary is missing from this release')
        return {'tag':tag,'manifest':doc,'asset':asset,'url':base+asset['filename'],
                'manifestBytes':(td/'manifest.json').read_bytes(),
                'signatureBytes':(td/'manifest.sig').read_bytes()}

def current():
    path=ADMIN/'release.json'
    return json.loads(path.read_text()) if path.exists() else {'version':'0.0.0','legacy':True}

def require_root():
    if os.geteuid()!=0:raise ValueError('Run installation or rollback with sudo')

def confirm(tag,yes):
    if yes:return
    if not sys.stdin.isatty():raise ValueError('Installation needs explicit --yes or an interactive confirmation')
    if input('Type '+tag+' to install this signed router update: ').strip()!=tag:
        raise ValueError('Update cancelled')

def install(tag,yes=False):
    require_root()
    if platform.machine() not in ('x86_64','amd64'):raise ValueError('This release is amd64 only')
    os_release=pathlib.Path('/etc/os-release').read_text()
    if 'ID=ubuntu' not in os_release or 'VERSION_ID="24.04"' not in os_release:
        raise ValueError('Router releases target Ubuntu 24.04')
    item=release(tag);old=current()
    if version(item['tag'])<=version(old['version']):raise ValueError('Release is not newer; use rollback for a previous installed version')
    confirm(item['tag'],yes)
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup=pathlib.Path('/var/backups/natdeck')/('release-'+stamp)
    ADMIN.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='fibernet-stage-',dir=ADMIN) as td:
        td=pathlib.Path(td);candidate=td/'natdeck'
        download(item['url'],candidate,item['asset']['size'])
        if candidate.stat().st_size!=item['asset']['size'] or digest(candidate)!=item['asset']['sha256']:
            raise ValueError('Release binary checksum or size is incorrect')
        header=candidate.read_bytes()[:20]
        if len(header)<20 or header[:6]!=b'\x7fELF\x02\x01' or header[18:20]!=b'\x3e\x00':
            raise ValueError('Release binary is not a 64-bit Linux x86 executable')
        candidate.chmod(0o755)
        result=guarded_binary_replace(candidate,backup)
        json_write(backup/'release.previous.json',old)
        atomic(backup/'manifest.json',item['manifestBytes']);atomic(backup/'manifest.sig',item['signatureBytes'])
        json_write(ADMIN/'previous.json',{'backup':str(backup),'version':old['version']})
        json_write(ADMIN/'release.json',{'version':item['tag'].lstrip('v'),'sha256':item['asset']['sha256']})
        return {**result,'version':item['tag'],'installed':True}

def rollback(yes=False):
    require_root();p=json.loads((ADMIN/'previous.json').read_text());backup=pathlib.Path(p['backup'])
    allowed=pathlib.Path('/var/backups/natdeck').resolve()
    if backup.resolve().parent!=allowed or backup.is_symlink():raise ValueError('Invalid rollback directory')
    confirm('rollback',yes)
    target=backup/'natdeck.previous'
    if not target.is_file():raise ValueError('Previous executable is missing')
    result=guarded_binary_replace(target,allowed/('rollback-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')))
    json_write(ADMIN/'release.json',json.loads((backup/'release.previous.json').read_text()))
    return {**result,'rolledBack':True,'version':p['version']}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['status','check','install','rollback'])
    parser.add_argument('--tag');parser.add_argument('--yes',action='store_true')
    args=parser.parse_args()
    try:
        if args.action=='status':result={'current':current(),'source':json.loads(CONFIG.read_text()),'automaticInstallation':False,'updaterFormat':UPDATER_FORMAT}
        elif args.action=='check':
            item=release(args.tag);result={'current':current(),'available':item['tag'],'signatureVerified':True,'updateAvailable':version(item['tag'])>version(current()['version'])}
        elif args.action=='install':result=install(args.tag,args.yes)
        else:result=rollback(args.yes)
        print(json.dumps(result,indent=2))
    except urllib.error.HTTPError as e:
        print(json.dumps({'error':'GitHub release is not published or accessible' if e.code==404 else 'GitHub request failed (%s)'%e.code}),file=sys.stderr);return 1
    except Exception as e:print(json.dumps({'error':str(e)}),file=sys.stderr);return 1
    return 0

if __name__=='__main__':sys.exit(main())

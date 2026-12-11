"""Download the complete offline dependency tree without installing host packages."""
import argparse,hashlib,json,os,pathlib,platform,subprocess
from build_release import DEPS

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',required=True);a=p.parse_args()
    if os.geteuid()!=0:raise ValueError('Run with sudo on the Ubuntu 24.04 amd64 build machine')
    release=pathlib.Path('/etc/os-release').read_text()
    if 'ID=ubuntu'not in release or 'VERSION_ID="24.04"'not in release or platform.machine()not in ('x86_64','amd64'):
        raise ValueError('Use Ubuntu 24.04 amd64 to resolve this installer dependency set')
    root=pathlib.Path(a.output).resolve();debs=root/'debs';lists=root/'apt-lists'
    for directory in [debs,lists/'partial',debs/'partial']:directory.mkdir(parents=True,exist_ok=True)
    status=root/'empty-status';status.touch()
    if status.stat().st_size:raise ValueError('The private dependency status file must be empty')
    options=['-o','Dir::State::Lists='+str(lists),'-o','Dir::State::status='+str(status),
             '-o','Dir::Cache::archives='+str(debs),'-o','Debug::NoLocking=1']
    subprocess.run(['apt-get',*options,'update'],check=True)
    subprocess.run(['apt-get',*options,'--download-only','--yes','--no-install-recommends','install',*DEPS],check=True)
    manifest=[]
    for f in sorted(debs.glob('*.deb')):
        info=subprocess.check_output(['dpkg-deb','--field',str(f),'Package','Version','Architecture'],text=True)
        h=hashlib.sha256()
        with f.open('rb')as source:
            for chunk in iter(lambda:source.read(1<<20),b''):h.update(chunk)
        manifest.append({'file':f.name,'control':info.strip(),'sha256':h.hexdigest(),'size':f.stat().st_size})
    (root/'runtime-manifest.json').write_text(json.dumps(manifest,indent=2))
    print('Verified APT dependency downloads:',len(manifest),'packages in',debs)

if __name__=='__main__':main()

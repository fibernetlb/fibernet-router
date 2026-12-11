"""Remaster a verified Ubuntu Server ISO, preserving BIOS and UEFI boot data."""
import argparse, gzip, hashlib, json, os, pathlib, shutil, subprocess, tempfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
BASE_SHA256='97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8'
BASE_NAME='ubuntu-24.04.5-live-server-amd64.iso'

def digest(p,kind='sha256'):
    h=hashlib.new(kind)
    with pathlib.Path(p).open('rb')as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()

def run(*args):
    try:return subprocess.check_output(list(map(str,args)),text=True,stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as error:raise RuntimeError(error.output[-6000:])from error

def package_index(directory):
    entries=[]
    for deb in sorted(directory.glob('*.deb')):
        control=run('dpkg-deb','-f',deb).strip()
        entries.append(control+'\nFilename: ./'+deb.name+'\nSize: '+str(deb.stat().st_size)+'\nSHA256: '+digest(deb)+'\n')
    data=('\n'.join(entries)+'\n').encode()
    (directory/'Packages').write_bytes(data);(directory/'Packages.gz').write_bytes(gzip.compress(data,mtime=0))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base',required=True);p.add_argument('--release',required=True)
    p.add_argument('--runtime-debs',required=True);p.add_argument('--output',required=True)
    p.add_argument('--xorriso',default='xorriso');args=p.parse_args()
    base=pathlib.Path(args.base).resolve();release=pathlib.Path(args.release).resolve();out=pathlib.Path(args.output).resolve()
    if digest(base)!=BASE_SHA256:raise ValueError('Ubuntu base ISO checksum does not match the verified release')
    if out.exists():raise ValueError('Output ISO already exists; choose a new output file')
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='fibernet-iso-',dir=out.parent)as tmp:
        tmp=pathlib.Path(tmp);payload=tmp/'fibernet';payload.mkdir()
        for name in ['manifest.json','manifest.sig','release-public.pem']:shutil.copy2(release/name,payload/name)
        shutil.copy2(ROOT/'installer/install.sh',payload/'install.sh')
        debs=payload/'debs';debs.mkdir()
        for f in pathlib.Path(args.runtime_debs).glob('*.deb'):os.link(f,debs/f.name)
        info=json.loads((release/'manifest.json').read_text());deb=release/info['package']['filename']
        os.link(deb,debs/deb.name);package_index(debs)
        if (ROOT/'README.md').exists():shutil.copy2(ROOT/'README.md',payload/'README.txt')
        sums=''.join(digest(f)+'  '+str(f.relative_to(payload))+'\n'for f in sorted(payload.rglob('*'))if f.is_file())
        (payload/'SHA256SUMS').write_text(sums)
        seed=tmp/'meta-data';seed.write_text('instance-id: fibernet-router-installer\n')
        original=tmp/'md5sum-original.txt'
        print(run(args.xorriso,'-osirrox','on','-indev','stdio:'+str(base),'-extract','/md5sum.txt',original),flush=True)
        replacements={'./boot/grub/grub.cfg':ROOT/'installer/grub.cfg',
                      './nocloud/user-data':ROOT/'installer/user-data','./nocloud/meta-data':seed}
        replacements.update({'./fibernet/'+str(f.relative_to(payload)):f for f in payload.rglob('*')if f.is_file()})
        lines=[]
        excluded={'./md5sum.txt','./boot.catalog','./boot/grub/i386-pc/eltorito.img'}
        for line in original.read_text().splitlines():
            row=line.split(None,1)
            if len(row)!=2:continue
            name=row[1].lstrip('*')
            if name not in replacements and name not in excluded:lines.append(line)
        lines+=['%s  %s'%(digest(f,'md5'),name)for name,f in sorted(replacements.items())]
        patched=tmp/'md5sum.txt';patched.write_text('\n'.join(lines)+'\n')
        command=[args.xorriso,'-indev','stdio:'+str(base),'-outdev','stdio:'+str(out),'-stdio_sync','end','-boot_image','any','replay',
            '-map',payload,'/fibernet','-map',ROOT/'installer/grub.cfg','/boot/grub/grub.cfg',
            '-map',ROOT/'installer/user-data','/nocloud/user-data','-map',seed,'/nocloud/meta-data',
            '-map',patched,'/md5sum.txt','-commit','-end']
        print(run(*command),flush=True)
    report={'image':out.name,'bytes':out.stat().st_size,'sha256':digest(out),'baseISO':BASE_NAME,
        'baseSHA256':BASE_SHA256,'installation':'Interactive disk/network/account selection',
        'routerSetup':'sudo fibernet-setup after reboot','configurationRestore':'Encrypted backup with staged Apply/Keep',
        'updates':'Signed manual releases from fibernetlb/fibernet-router'}
    out.with_suffix('.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

if __name__=='__main__':main()

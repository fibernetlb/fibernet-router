"""Verify downloaded parts and reconstruct a bootable ISO, on Windows or Linux."""
import argparse,hashlib,json,pathlib,os

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('manifest');p.add_argument('--output');a=p.parse_args()
    manifest=pathlib.Path(a.manifest);d=json.loads(manifest.read_text());out=pathlib.Path(a.output or d['iso'])
    if pathlib.Path(d['iso']).name!=d['iso']or not d['iso'].endswith('.iso'):raise ValueError('Invalid ISO filename')
    if out.exists():raise ValueError('Output already exists')
    temporary=out.with_name(out.name+'.assembling');total=hashlib.sha256();count=0
    try:
        with temporary.open('xb')as target:
            for item in d['parts']:
                if pathlib.Path(item['name']).name!=item['name']:raise ValueError('Invalid part filename')
                part=manifest.parent/item['name'];h=hashlib.sha256();size=0
                with part.open('rb')as f:
                    for chunk in iter(lambda:f.read(1024*1024),b''):
                        h.update(chunk);total.update(chunk);target.write(chunk);size+=len(chunk);count+=len(chunk)
                if h.hexdigest()!=item['sha256']or size!=item['size']:raise ValueError('Part failed checksum: '+part.name)
        if total.hexdigest()!=d['sha256']or count!=d['size']:raise ValueError('Reconstructed ISO checksum failed')
        os.replace(temporary,out);print('Verified ISO: '+str(out))
    finally:temporary.unlink(missing_ok=True)

if __name__=='__main__':main()

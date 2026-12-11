"""Reconstruct the exact signed ISO on a release runner; signing keys stay offline."""
import argparse,hashlib,json,pathlib,re,subprocess,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[1]
BASE_URL='https://releases.ubuntu.com/24.04/ubuntu-24.04.5-live-server-amd64.iso'
BASE_SHA='97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8'
def sha(p):
 with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def signed(p):
 subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(ROOT/'keys/release-public.pem'),'-rawin','-in',str(p),'-sigfile',str(p)+'.sig'],check=True)
 return json.loads(p.read_text())
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('directory');a=p.parse_args();d=pathlib.Path(a.directory).resolve()
 t=signed(d/'iso-transport.json');m=signed(d/'fibernet-router-1.0.0-amd64.iso.parts.json')
 if t.get('format')!=1 or t['baseURL']!=BASE_URL or t['baseSHA256']!=BASE_SHA:raise ValueError('Untrusted base image')
 if t['iso']!=m['iso'] or t['sha256']!=m['sha256'] or t['size']!=m['size']:raise ValueError('Signed ISO metadata mismatch')
 for name in [t['iso'],t['patch']]:
  if pathlib.Path(name).name!=name or not re.fullmatch(r'[A-Za-z0-9._-]+',name):raise ValueError('Unsafe filename')
 patch=d/t['patch']
 if patch.stat().st_size!=t['patchSize'] or sha(patch)!=t['patchSHA256']:raise ValueError('Patch checksum mismatch')
 base=d/'ubuntu-base.iso'
 with urllib.request.urlopen(BASE_URL,timeout=60)as response,base.open('xb')as f:
  for chunk in iter(lambda:response.read(4<<20),b''):f.write(chunk)
 if sha(base)!=BASE_SHA:raise ValueError('Ubuntu base checksum mismatch')
 image=d/t['iso'];subprocess.run(['xdelta3','-d','-s',str(base),str(patch),str(image)],check=True)
 if image.stat().st_size!=t['size'] or sha(image)!=t['sha256']:raise ValueError('Reconstructed ISO mismatch')
 subprocess.run(['python3',str(ROOT/'tools/split_iso.py'),str(image),'--output',str(d/'parts')],check=True)
 actual=json.loads((d/'parts'/(t['iso']+'.parts.json')).read_text())
 if actual!=m:raise ValueError('Reconstructed part checksums differ')
 print('EXACT_SIGNED_ISO_RECONSTRUCTED',flush=True)
if __name__=='__main__':main()

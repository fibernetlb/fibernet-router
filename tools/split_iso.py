"""Keep GitHub assets below 2 GiB; reassemble the ISO before using it."""
import argparse,hashlib,json,pathlib

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('iso');p.add_argument('--output',required=True);a=p.parse_args()
    source=pathlib.Path(a.iso);out=pathlib.Path(a.output);out.mkdir(parents=True,exist_ok=True)
    parts=[];total=hashlib.sha256();limit=1536*1024*1024
    with source.open('rb')as f:
        index=1
        while True:
            first=f.read(1024*1024)
            if not first:break
            name=source.name+'.part%02d'%index;path=out/name;h=hashlib.sha256();size=0
            with path.open('wb')as target:
                chunk=first
                while chunk:
                    target.write(chunk);h.update(chunk);total.update(chunk);size+=len(chunk)
                    if size>=limit:break
                    chunk=f.read(min(1024*1024,limit-size))
            parts.append({'name':name,'size':size,'sha256':h.hexdigest()});index+=1
    (out/(source.name+'.parts.json')).write_text(json.dumps({'iso':source.name,'size':source.stat().st_size,'sha256':total.hexdigest(),'parts':parts},indent=2))
    print(json.dumps({'parts':len(parts),'isoSHA256':total.hexdigest()}))

if __name__=='__main__':main()

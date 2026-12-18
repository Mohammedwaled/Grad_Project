import urllib.request as u,urllib.parse as q,xml.etree.ElementTree as E,concurrent.futures as cf,pathlib,json
base='https://cse-cic-ids2018.s3.amazonaws.com/'
items=E.fromstring(u.urlopen(base+'?list-type=2&prefix=Processed').read())
jobs=[]
for obj in items.findall('{*}Contents'):
 key=obj.findtext('{*}Key');size=int(obj.findtext('{*}Size'))
 if not any(day in key for day in ('15-02-2018','14-02-2018','22-02-2018')):continue
 for i in range(12):jobs.append((key,size,i))
def download(args):
 key,size,i=args;start=i*size//12;end=min(start+262143,size-1);url=base+q.quote(key)
 req=u.Request(url,headers={'Range':f'bytes={start}-{end}'})
 for attempt in range(4):
  try:
   with u.urlopen(req,timeout=35) as f:
    assert f.status==206 and f.headers['Content-Range'].startswith(f'bytes {start}-{end}/')
    lines=f.read().splitlines()[1:-1]
    if i==0:
     head=u.urlopen(u.Request(url,headers={'Range':'bytes=0-4095'})).read().splitlines()[0]
     pathlib.Path(key.split('/')[-1]+'.header').write_bytes(head+b'\n')
   pathlib.Path(key.split('/')[-1]+f'.{i}.part').write_bytes(b'\n'.join(lines)+b'\n');return
  except Exception:
   if attempt==3:raise
with cf.ThreadPoolExecutor(max_workers=12) as pool:list(pool.map(download,jobs))
print('finished',len(jobs))

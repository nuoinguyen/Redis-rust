"""Scaled opt-in V2 process acceptance. Not a hardware or release gate."""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import Client
from compatibility.differential import run as differential
from nvme_matrix import server, run_case, connect
from evidence import equal,require

ENGINES=('redis-aof-always','rustcache-disk','rustcache-hybrid','rustcache-v2-disk','rustcache-v2-hybrid')

def cli(binary,db,fmt,*args,ok=True):
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    env.update(RUSTCACHE_DB=str(db),RUSTCACHE_STORAGE_FORMAT=fmt,RUSTCACHE_PAGE_CACHE_MB='8',RUSTCACHE_LOGICAL_QUOTA_MB='32')
    p=subprocess.run([str(binary),*map(str,args)],env=env,capture_output=True,text=True,timeout=90)
    require((p.returncode==0)==ok,f'CLI {args} ({fmt}) unexpected exit {p.returncode}: {p.stderr}')
    return p.stdout

def acceptance(root,logs,binary,default,redis):
    src=root/'source';dst=root/'destination';ref=root/'reference'
    for d in (src,dst,ref):d.mkdir()
    source=src/'cache.redb';target=dst/'cache.redb'
    large=hashlib.shake_256(b'v2-migration').digest(1024*1024)
    with server('rustcache-hybrid',src,binary,redis,2,32,logs/'source.log') as (_,port):
        with connect(port) as c:
            equal(c.cmd('MSET',b'a\x00',large,'empty',b''),b'OK','seed')
            equal(c.cmd('SET','ttl','value','PX',120000),b'OK','seed TTL')
            before=c.cmd('PTTL','ttl')
    require(before>0,'source TTL')
    cli(binary,source,'v2','--check',ok=False)
    cli(binary,target,'v2','--check',ok=False)
    require(not target.exists(),'check created missing database')
    cli(binary,source,'v2','--migrate-v2',target)
    cli(binary,source,'v2','--migrate-v2',target,ok=False)
    cli(binary,target,'v2','--init-v2',ok=False)
    cli(binary,target,'v1','--check',ok=False)
    cli(default,target,'v1','--check',ok=False)
    cli(default,target,'v2','--check',ok=False)
    cli(binary,target,'v2','--check')
    with server('rustcache-v2-hybrid',dst,binary,redis,2,32,logs/'destination.log') as (_,port):
        with connect(port) as c:
            equal(c.cmd('MGET',b'a\x00','empty','missing'),[large,b'',None],'migrated values')
            require(0<c.cmd('PTTL','ttl')<=before,'absolute TTL not preserved')
            equal(c.cmd('SET','v2-only','yes'),b'OK','V2 write')
    cli(binary,target,'v2','--compact')
    cli(binary,target,'v2','--storage-stats')
    with server('rustcache-v2-hybrid',dst,binary,redis,2,32,logs/'restart.log') as (_,port):
        with connect(port) as c:
            equal(c.cmd('MGET',b'a\x00','empty','v2-only'),[large,b'',b'yes'],'reopen after compact')
    with server('rustcache-hybrid',src,binary,redis,2,32,logs/'source-reopen.log') as (_,port):
        with connect(port) as c:equal(c.cmd('MGET',b'a\x00','v2-only'),[large,None],'source unchanged')
    for engine in ('rustcache-v2-disk','rustcache-v2-hybrid'):
        folder=root/engine;folder.mkdir()
        # Fresh reference per run to avoid prior command state.
        reference=root/(engine+'-redis');reference.mkdir()
        with server(engine,folder,binary,redis,2,32,logs/(engine+'.log')) as (_,port):
            with server('redis-aof-always',reference,binary,redis,2,32,logs/(engine+'-redis.log')) as (_,rport):
                with Client(port) as a,Client(rport) as b:differential(a,b)
    return {'migration':'PASS','format_guard':'PASS','compaction_reopen':'PASS','differential_disk':'PASS','differential_hybrid':'PASS'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=pathlib.Path,required=True)
    p.add_argument('--default-binary',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    binary=a.binary.resolve(strict=True);default=a.default_binary.resolve(strict=True)
    redis=pathlib.Path(shutil.which('redis-server') or '/nonexistent').absolute()
    require(redis.is_file(),'Redis unavailable')
    logs=a.output.parent/'v2-runtime-logs';logs.mkdir(exist_ok=False)
    report={'sha':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        'scope':'scaled Linux process tests; not NVMe, hard RAM cap, power-loss or production acceptance',
        'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
        'default_binary_sha256':hashlib.sha256(default.read_bytes()).hexdigest(),
        'redis_version':subprocess.check_output([str(redis),'--version'],text=True).strip(),
        'clients':2,'keys':64,'value_bytes':65536,'operations_per_case':128,'complete':False,'cases':[]}
    def save():
        tmp=a.output.with_suffix('.tmp');tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n');tmp.replace(a.output)
    require(not a.output.exists(),'output already exists');save()
    try:
        with tempfile.TemporaryDirectory(prefix='rustcache-v2-runtime-') as tmp:
            root=pathlib.Path(tmp)
            report['acceptance']=acceptance(root,logs,binary,default,redis);save()
            for engine in ENGINES:
                for distribution,ratio in [('hot80',.95),('uniform',.50)]:
                    for pipeline in (1,16):
                        label=f'{engine}-{distribution}-p{pipeline}'
                        with tempfile.TemporaryDirectory(prefix=label+'-',dir=root) as folder:
                            row=run_case(pathlib.Path(folder),logs/(label+'.log'),binary,redis,engine,distribution,ratio,pipeline,2,64,65536,128)
                        report['cases'].append(row);save()
        equal(len(report['cases']),20,'matrix completeness')
        report['complete']=True
    except Exception as e:
        report['error']=str(e);raise
    finally:save()

if __name__=='__main__':main()

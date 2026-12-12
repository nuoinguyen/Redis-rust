"""Scaled opt-in V2 process acceptance. Not a hardware or release gate."""
import argparse, concurrent.futures, hashlib, json, os, pathlib, shutil, socket, stat, subprocess, sys, tempfile, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import Client
from compatibility.differential import run as differential
from nvme_matrix import server, run_case, connect, info, tuning_cases
from evidence import equal,require

ENGINES=('redis-aof-always','rustcache-disk','rustcache-hybrid','rustcache-v2-disk','rustcache-v2-hybrid')

def cli(binary,db,fmt,*args,ok=True):
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    env.update(RUSTCACHE_DB=str(db),RUSTCACHE_STORAGE_FORMAT=fmt,RUSTCACHE_PAGE_CACHE_MB='8',RUSTCACHE_LOGICAL_QUOTA_MB='32')
    p=subprocess.run([str(binary),*map(str,args)],env=env,capture_output=True,text=True,timeout=90)
    require((p.returncode==0)==ok,f'CLI {args} ({fmt}) unexpected exit {p.returncode}: {p.stderr}')
    return p.stdout

def rejected_start(binary,db,fmt):
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    env.update(RUSTCACHE_DB=str(db),RUSTCACHE_STORAGE_FORMAT=fmt,RUSTCACHE_ADDR=f'127.0.0.1:{port}',RUSTCACHE_PAGE_CACHE_MB='8')
    p=subprocess.run([str(binary)],env=env,capture_output=True,text=True,timeout=15)
    require(p.returncode!=0,f'wrong format startup accepted: {fmt}')
    require('storage' in p.stderr.lower() or 'v2' in p.stderr.lower(),f'unexpected rejection: {p.stderr}')

def runtime_policies(root,logs,binary,redis):
    group=root/'group';group.mkdir()
    with server('rustcache-v2-hybrid',group,binary,redis,4,4,logs/'group.log',
                extra={'RUSTCACHE_GROUP_COMMIT_US':1000,'RUSTCACHE_GROUP_COMMIT_MODE':'adaptive'}) as (_,port):
        def worker(w):
            with connect(port) as c:
                for i in range(12):
                    equal(c.cmd('SET',f'g:{w}:{i}',bytes([w,i])*128),b'OK','group ACK')
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(worker,range(4)))
        telemetry=info(port)
        equal(int(telemetry['group_writes']),48,'group writes')
        require(int(telemetry['group_commits'])>0,'group commit missing')
        equal(int(telemetry['storage_format_version']),2,'format')
        equal(int(telemetry['storage_chunk_bytes']),61440,'chunk')
    with server('rustcache-v2-hybrid',group,binary,redis,2,4,logs/'group-restart.log') as (_,port):
        with connect(port) as c:
            for w in range(4):
                for i in range(12):equal(c.cmd('GET',f'g:{w}:{i}'),bytes([w,i])*128,'group durable value')
    for policy in ('allkeys-storage-order','allkeys-lfu-approx'):
        folder=root/policy;folder.mkdir()
        payload=b'x'*(400*1024)
        with server('rustcache-v2-hybrid',folder,binary,redis,2,1,logs/(policy+'.log'),
                    extra={'RUSTCACHE_DISK_EVICTION':policy}) as (_,port):
            with connect(port) as c:
                for k in ('a','b','c'):equal(c.cmd('SET',k,payload),b'OK','eviction write')
                equal(c.cmd('GET','c'),payload,'incoming protected')
                equal(c.cmd('EXISTS','a','b'),1,'one victim')
                result=c.cmd('SET','too-big',b'z'*(2*1024*1024))
                require(isinstance(result,tuple) and result[0]=='error','oversized quota admitted')
                equal(c.cmd('EXISTS','a','b','c'),2,'failed admission evicted data')
            telemetry=info(port)
            equal(int(telemetry['evicted_keys']),1,'eviction count')
            require(int(telemetry['logical_bytes'])<=1024*1024,'quota breached')
    folder=root/'pressure';folder.mkdir();sample=root/'memory.current';sample.write_text('1')
    with server('rustcache-v2-hybrid',folder,binary,redis,2,4,logs/'pressure.log',
                extra={'RUSTCACHE_MEMORY_SAMPLE_FILE':sample,'RUSTCACHE_MEMORY_HIGH_MB':2,'RUSTCACHE_MEMORY_LOW_MB':1}) as (_,port):
        def wait_blocked(want):
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                if int(info(port)['memory_pressure_blocked'])==want:return
                time.sleep(.05)
            raise AssertionError('memory pressure did not transition')
        with connect(port) as c:
            equal(c.cmd('SET','keep','value'),b'OK','pressure seed')
            sample.write_text(str(3*1024*1024));wait_blocked(1)
            result=c.cmd('GET','keep')
            require(isinstance(result,tuple) and b'BUSY' in result[1],'pressure did not reject GET')
            equal(c.cmd('PING'),b'PONG','pressure diagnostics')
            equal(c.cmd('DEL','keep'),1,'pressure recovery delete')
            sample.write_text(str(1024*1024));wait_blocked(0)
            equal(c.cmd('GET','keep'),None,'deleted during pressure')
            equal(c.cmd('SET','keep','new'),b'OK','pressure recovery')
    return {'group_commit':'PASS','eviction_policies':'PASS','memory_pressure':'PASS'}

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
    rejected_start(binary,source,'v2')
    cli(binary,source,'v2','--check',ok=False)
    cli(binary,target,'v2','--check',ok=False)
    require(not target.exists(),'check created missing database')
    cli(binary,source,'v2','--migrate-v2',target)
    cli(binary,source,'v2','--migrate-v2',target,ok=False)
    cli(binary,target,'v2','--init-v2',ok=False)
    rejected_start(binary,target,'v1')
    rejected_start(default,target,'v1')
    rejected_start(default,target,'v2')
    require(stat.S_IMODE(target.stat().st_mode)&0o077==0,'migration file is not private')
    cli(binary,target,'v1','--check',ok=False)
    cli(default,target,'v1','--check',ok=False)
    cli(default,target,'v2','--check',ok=False)
    cli(binary,target,'v2','--check')
    # Unsupported chunk selection must fail before creating a file.
    bad=root/'invalid-chunk.redb'
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    env.update(RUSTCACHE_DB=str(bad),RUSTCACHE_STORAGE_FORMAT='v2',RUSTCACHE_V2_CHUNK_KB='61')
    invalid=subprocess.run([str(binary),'--init-v2'],env=env,capture_output=True,timeout=30)
    require(invalid.returncode!=0 and not bad.exists(),'invalid chunk created database')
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
        cli(binary,folder/'cache.redb','v2','--init-v2')
        require(stat.S_IMODE((folder/'cache.redb').stat().st_mode)&0o077==0,'init file is not private')
        # Fresh reference per run to avoid prior command state.
        reference=root/(engine+'-redis');reference.mkdir()
        with server(engine,folder,binary,redis,2,32,logs/(engine+'.log')) as (_,port):
            with server('redis-aof-always',reference,binary,redis,2,32,logs/(engine+'-redis.log')) as (_,rport):
                with Client(port) as a,Client(rport) as b:differential(a,b)
    return {'migration':'PASS','format_guard':'PASS','startup_format_guard':'PASS','private_file':'PASS','compaction_reopen':'PASS','differential_disk':'PASS','differential_hybrid':'PASS',**runtime_policies(root,logs,binary,redis)}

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
        'clients':2,'keys':64,'value_bytes':65536,'operations_per_case':128,'complete':False,'cases':[],'large_value_cases':[],'tuning_cases':[]}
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
            # Separate multi-chunk workload: no pipeline send/read deadlock
            # with large replies, and do not mix its results with 64 KiB cases.
            for engine in ('rustcache-disk','rustcache-hybrid','rustcache-v2-disk','rustcache-v2-hybrid'):
                label=f'{engine}-large-uniform-p1'
                with tempfile.TemporaryDirectory(prefix=label+'-',dir=root) as folder:
                    row=run_case(pathlib.Path(folder),logs/(label+'.log'),binary,redis,engine,'uniform',.50,1,2,64,1024*1024,64)
                report['large_value_cases'].append(row);save()
            for chunk,page in tuning_cases():
                label=f'v2-tuning-chunk{chunk}-page{page}'
                with tempfile.TemporaryDirectory(prefix=label+'-',dir=root) as folder:
                    row=run_case(pathlib.Path(folder),logs/(label+'.log'),binary,redis,'rustcache-v2-hybrid','uniform',.50,1,
                                 2,64,256*1024,64,extra={'RUSTCACHE_V2_CHUNK_KB':chunk,'RUSTCACHE_PAGE_CACHE_MB':page})
                report['tuning_cases'].append(row);save()
        equal(len(report['tuning_cases']),6,'tuning matrix completeness')
        equal(len(report['cases']),20,'matrix completeness')
        equal(len(report['large_value_cases']),4,'large value matrix completeness')
        report['complete']=True
    except Exception as e:
        report['error']=str(e);raise
    finally:save()

if __name__=='__main__':main()

"""Bounded mixed workload under cgroup v2, followed by abrupt process recovery.
No production endpoint; all writes stay within a disposable Docker volume.
SIGKILL is issued after acknowledged workload drains, not during a commit.
"""
import argparse, concurrent.futures, hashlib, json, os, pathlib, subprocess, threading, time, uuid
from support import Client
from integration.container_runtime import docker, inspect, wait_ready
from performance.dataset_stress import accounting, check_accounting, disk_accounting, MIB
ROOT=pathlib.Path(__file__).resolve().parents[2]
WORKERS=4
KEYS=16
def value(worker,key,revision,size=MIB):
    seed=hashlib.sha256(f'{worker}:{key}:{revision}'.encode()).digest()
    return seed*(size//len(seed))
def connect(port):
    c=Client(port);c.s.settimeout(30)
    if c.cmd('AUTH','test-only')!=b'OK':
        c.close();raise RuntimeError('authentication failed')
    return c
def info(port):
    with connect(port) as c:
        return {k.decode():int(v) for k,v in (line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line) if v.isdigit()}
def run(args):
    if not 5<=args.seconds<=1800:raise ValueError('duration must be 5–1800 seconds')
    fmt=args.storage_format
    image=json.loads(docker('image','inspect',args.image))[0]
    image_id=image['Id']
    revision=(image['Config'].get('Labels') or {}).get('org.opencontainers.image.revision')
    if args.require_image_revision:
        assert revision==os.environ['GITHUB_SHA'],'image candidate mismatch'
    cid=docker('create','--memory','256m','--memory-swap','256m','--cpus','2',
        '--pids-limit','128','--cap-drop','ALL','--security-opt','no-new-privileges',
        '-p','127.0.0.1::6380','-e','RUSTCACHE_PASSWORD=test-only','-e',f'RUSTCACHE_STORAGE_FORMAT={fmt}',
        '-e','RUSTCACHE_PAGE_CACHE_MB=8','-e','RUSTCACHE_HOT_CACHE_MB=16',
        '-e','RUSTCACHE_MAX_CONNECTIONS=8','-e','RUSTCACHE_CONNECTION_BUDGET_MB=256',
        '-e','RUSTCACHE_MEMORY_BUDGET_MB=256','-e','RUSTCACHE_ACTIVE_REQUEST_BUDGET_MB=128',
        '-e','RUSTCACHE_MAX_WORK=8','-e','RUSTCACHE_LOGICAL_QUOTA_MB=128',
        '-e','RUSTCACHE_DISK_EVICTION=noeviction','-e','RUSTCACHE_GROUP_COMMIT_US=1000',
        '-e','RUSTCACHE_GROUP_COMMIT_MODE=adaptive','-e','RUSTCACHE_CLEANUP_MS=50',
        '-e','RUSTCACHE_RESPONSE_TIMEOUT_MS=10000',image_id)
    report={'sha':os.getenv('GITHUB_SHA','local'),'storage_format':fmt,'scope':'bounded mixed workload; drained SIGKILL recovery, not power-loss or mid-commit fault',
        'evidence_schema':2,'duration_requested_seconds':args.seconds,'workers':WORKERS,'memory_mib':256,'image_id':image_id,'image_revision':revision,'complete':False}
    def save():
        tmp=args.output.with_suffix('.tmp')
        tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
        tmp.replace(args.output)
    try:
        save()
        if fmt=='v2':
            name='rustcache-mixed-init-'+uuid.uuid4().hex
            try:
                docker('run','--rm','--name',name,'--network','none','--memory','256m','--memory-swap','256m',
                       '--cap-drop','ALL','--security-opt','no-new-privileges','--volumes-from',cid,
                       '-e','RUSTCACHE_STORAGE_FORMAT=v2','-e','RUSTCACHE_PAGE_CACHE_MB=8',image_id,'--init-v2')
            finally:
                subprocess.run(['docker','rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90)
        docker('start',cid)
        assert inspect(cid)['Image']==image_id,'unexpected running image'
        port=wait_ready(cid)
        assert info(port).get('storage_format_version',1)==(2 if fmt=='v2' else 1)
        report['initial_memory']=accounting(cid,native=fmt=='v2');check_accounting(report['initial_memory'],256*MIB,4*MIB)
        report['initial_disk']=disk_accounting(cid,native=fmt=='v2');save()
        if report['initial_disk']['filesystem_available_bytes']<1024*MIB:raise RuntimeError('insufficient disposable volume headroom')
        with connect(port) as c:
            assert c.cmd('SET','shared-count','0')==b'OK'
            for w in range(WORKERS):
                for k in range(KEYS):
                    assert c.cmd('SET',f'large:{w}:{k}',value(w,k,0))==b'OK'
                assert c.cmd('MSET',f'pair:{w}:a','0',f'pair:{w}:b','0')==b'OK'
        before=info(port)
        barrier=threading.Barrier(WORKERS,timeout=30)
        deadline=[0.0]
        stop_event=threading.Event()
        progress_lock=threading.Lock()
        progress=[0]*WORKERS
        def worker(w):
            revisions=[0]*KEYS
            rounds=0;operations=0;max_ms=0.0;total_ms=0.0
            with connect(port) as c:
                barrier.wait()
                if w==0:deadline[0]=time.monotonic()+args.seconds
                barrier.wait()
                def cmd(*parts):
                    nonlocal operations,max_ms,total_ms
                    start=time.monotonic();r=c.cmd(*parts);elapsed=(time.monotonic()-start)*1000
                    operations+=1;max_ms=max(max_ms,elapsed);total_ms+=elapsed
                    if isinstance(r,tuple) and r[0]=='error':raise RuntimeError(f'{parts[0]} rejected: {r}')
                    return r
                while not stop_event.is_set() and (rounds<8 or time.monotonic()<deadline[0]):
                    rounds+=1;k=(rounds-1)%KEYS
                    key=f'large:{w}:{k}'
                    assert cmd('GET',key)==value(w,k,revisions[k])
                    assert cmd('SET',key,value(w,k,rounds))==b'OK';revisions[k]=rounds
                    assert cmd('SET',f'small:{w}',value(w,k,rounds,64*1024))==b'OK'
                    assert cmd('GET',f'small:{w}')==value(w,k,rounds,64*1024)
                    assert cmd('MSET',f'pair:{w}:a',rounds,f'pair:{w}:b',rounds)==b'OK'
                    expected=str(rounds).encode()
                    assert cmd('MGET',f'pair:{w}:a',f'pair:{w}:b')==[expected,expected]
                    assert cmd('SET',f'expire:{w}','temp','PX',500)==b'OK'
                    assert cmd('INCR','shared-count')>0
                    assert cmd('DEL',f'absent:{w}')==0
                    with progress_lock:
                        progress[w]=rounds
                return {'worker':w,'rounds':rounds,'operations':operations,'max_ms':max_ms,
                    'total_ms':total_ms,'revisions':revisions}
        begin=time.monotonic()
        report['periodic_memory']=[]
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            futures=[pool.submit(worker,w) for w in range(WORKERS)]
            pending=set(futures)
            try:
                while pending:
                    done,pending=concurrent.futures.wait(pending,timeout=30,return_when=concurrent.futures.FIRST_EXCEPTION)
                    for future in done:future.result()
                    if pending:
                        sample=accounting(cid,native=fmt=='v2')
                        disk=disk_accounting(cid,native=fmt=='v2')
                        with progress_lock:
                            completed_rounds=list(progress)
                        report['periodic_memory'].append({'elapsed_seconds':time.monotonic()-begin,**sample,
                            'disk':disk,'completed_rounds':completed_rounds})
                        save();check_accounting(sample,256*MIB,4*MIB)
                report['workers_result']=[future.result() for future in futures]
            finally:
                stop_event.set()
        report['elapsed_seconds']=time.monotonic()-begin
        report['operations']=sum(w['operations'] for w in report['workers_result'])
        expected_count=sum(w['rounds'] for w in report['workers_result'])
        assert report['operations']==9*expected_count
        after=info(port)
        report['telemetry_before']=before;report['telemetry_after']=after
        for metric in ('request_admission_rejections','response_timeouts','commit_errors','group_admission_rejections'):
            assert after[metric]==before[metric],(metric,before[metric],after[metric])
        assert 1<=after['active_request_peak']<=4
        assert after['group_writes']>before['group_writes']
        assert after['storage_commit_uncertain']==0
        report['before_kill_memory']=accounting(cid,native=fmt=='v2')
        report['before_kill_disk']=disk_accounting(cid,native=fmt=='v2');save()
        check_accounting(report['before_kill_memory'],256*MIB,4*MIB)
        # All workers have completed; no unknown in-flight write is retried.
        docker('kill','--signal','KILL',cid)
        state=inspect(cid)['State']
        assert state['ExitCode']==137 and not state['OOMKilled'],state
        report['kill_exit_code']=state['ExitCode'];save()
        docker('start',cid);port=wait_ready(cid)
        assert info(port).get('storage_format_version',1)==(2 if fmt=='v2' else 1)
        time.sleep(.6)
        checked=0
        with connect(port) as c:
            assert c.cmd('GET','shared-count')==str(expected_count).encode();checked+=1
            for w in report['workers_result']:
                i=w['worker'];r=w['rounds']
                for k,rev in enumerate(w['revisions']):
                    assert c.cmd('GET',f'large:{i}:{k}')==value(i,k,rev);checked+=1
                assert c.cmd('GET',f'small:{i}')==value(i,(r-1)%KEYS,r,64*1024);checked+=1
                assert c.cmd('MGET',f'pair:{i}:a',f'pair:{i}:b')==[str(r).encode()]*2;checked+=2
                assert c.cmd('GET',f'expire:{i}') is None
        report['verified_records']=checked
        assert checked==1+WORKERS*(KEYS+3)
        report['after_restart_memory']=accounting(cid,native=fmt=='v2');save()
        check_accounting(report['after_restart_memory'],256*MIB,4*MIB)
        report['after_restart_disk']=disk_accounting(cid,native=fmt=='v2')
        docker('stop','--time','30',cid)
        state=inspect(cid)['State'];assert state['ExitCode']==0 and not state['OOMKilled'],state
        report['complete']=True
    except Exception as e:
        report['error']=str(e);raise
    finally:
        try:subprocess.run(['docker','rm','-f','-v',cid],check=True,timeout=90)
        except Exception as e:
            report['complete']=False;report['cleanup_error']=str(e);raise
        finally:save()
    print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image',default='rustcache:ci')
    p.add_argument('--storage-format',choices=('v1','v2'),default='v1')
    p.add_argument('--seconds',type=int,default=15)
    p.add_argument('--require-image-revision',action='store_true')
    p.add_argument('--output',type=pathlib.Path,default=ROOT/'mixed-stress-results.json')
    run(p.parse_args())

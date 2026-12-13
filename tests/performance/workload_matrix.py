"""Changed-value read/write matrix on isolated RustCache instances.
Each worker owns disjoint keys, tracks expected state in request order and
validates every reply. Pipeline latency is enqueue-to-observed-reply latency,
not isolated server command service time. No production endpoints.
"""
import concurrent.futures,hashlib,json,os,pathlib,random,tempfile,time
from support import Client,start
ROOT=pathlib.Path(__file__).resolve().parents[2]
WORKERS=4
KEYS=64
HOT=8
SIZE=16*1024
OPS=512
def value(w,k,revision):
    seed=hashlib.sha256(f'{w}:{k}:{revision}'.encode()).digest()
    return seed*(SIZE//32)
def key(w,k):return f'w:{w}:{k}'
def connect(port):
    c=Client(port);c.s.settimeout(30)
    if c.cmd('AUTH','test-only')!=b'OK':c.close();raise RuntimeError('authentication failed')
    return c
def info(port):
    with connect(port) as c:
        return {k.decode():int(v) for k,v in (line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line) if v.isdigit()}
def quantile(values,q):
    values=sorted(values)
    return values[max(0,int(q*len(values)+.999999)-1)] if values else None
def run(path,mode,policy,distribution,pipeline):
    p,port=start(path,mode,64,{'RUSTCACHE_HOT_CACHE_MB':'1',
        'RUSTCACHE_L1_WRITE_POLICY':policy,'RUSTCACHE_DISK_EVICTION':'noeviction',
        'RUSTCACHE_GROUP_COMMIT_US':'0','RUSTCACHE_CLEANUP_MS':'60000'})
    try:
        with connect(port) as c:
            for w in range(WORKERS):
                for k in range(KEYS):assert c.cmd('SET',key(w,k),value(w,k,0))==b'OK'
            for _ in range(2):
                for w in range(WORKERS):
                    for k in range(HOT):assert c.cmd('GET',key(w,k))==value(w,k,0)
        before=info(port)
        assert before['l1_write_allocate']==int(policy=='write-allocate')
        def worker(w,conn):
            rng=random.Random(1200+w)
            revisions=[0]*KEYS
            lat={'read':[],'write':[],'hot_read':[],'cold_read':[]}
            batches=[]
            for offset in range(0,OPS,pipeline):
                count=min(pipeline,OPS-offset);frames=[];expected=[]
                for _ in range(count):
                    k=(rng.randrange(HOT) if rng.random()<.8 else rng.randrange(HOT,KEYS)) if distribution=='hot80' else rng.randrange(KEYS)
                    if rng.random()<.8:
                        frames.append(Client.frame('GET',key(w,k)))
                        expected.append(('read',k,value(w,k,revisions[k])))
                    else:
                        revisions[k]+=1
                        frames.append(Client.frame('SET',key(w,k),value(w,k,revisions[k])))
                        expected.append(('write',k,b'OK'))
                # 16 * 16 KiB worst-case payload; bounded both ways.
                begin=time.perf_counter_ns()
                conn.s.sendall(b''.join(frames))
                for typ,k,want in expected:
                    actual=conn.read()
                    elapsed=(time.perf_counter_ns()-begin)/1e6
                    assert actual==want,(w,k,typ,'reply mismatch')
                    lat[typ].append(elapsed)
                    if typ=='read':lat['hot_read' if k<HOT else 'cold_read'].append(elapsed)
                batches.append((time.perf_counter_ns()-begin)/1e6)
            return lat,batches,revisions
        # Bind each connection to its worker, without sharing streams.
        def execute(w):
            with connect(port) as conn:
                return worker(w,conn)
        begin=time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            results=list(pool.map(execute,range(WORKERS)))
        elapsed=time.perf_counter()-begin
        after=info(port)
        with connect(port) as c:
            for w,(_,_,revisions) in enumerate(results):
                for k,revision in enumerate(revisions):
                    assert c.cmd('GET',key(w,k))==value(w,k,revision)
        lat={name:[v for r in results for v in r[0][name]] for name in ('read','write','hot_read','cold_read')}
        all_samples=lat['read']+lat['write']
        assert len(all_samples)==WORKERS*OPS
        delta={k:after[k]-before[k] for k in ('l1_hits','l1_misses','l1_admission_skips','commit_attempts','commit_errors','request_admission_rejections','response_timeouts')}
        assert all(delta[k]==0 for k in ('commit_errors','request_admission_rejections','response_timeouts')),delta
        assert delta['l1_hits']+delta['l1_misses']==len(lat['read']),delta
        assert len(lat['write'])>0
        report={'mode':mode,'policy':policy,'distribution':distribution,'pipeline':pipeline,
            'operations':len(all_samples),'seconds':elapsed,'ops_per_sec':len(all_samples)/elapsed,
            'p50_ms':quantile(all_samples,.5),'p95_ms':quantile(all_samples,.95),'p99_ms':quantile(all_samples,.99),
            'latency_by_type':{k:{'count':len(v),'p99_ms':quantile(v,.99)} for k,v in lat.items()},
            'batch_p99_ms':quantile([v for r in results for v in r[1]],.99),'telemetry_delta':delta,
            'l1_hit_ratio':delta['l1_hits']/max(1,len(lat['read'])),'verified_records':WORKERS*KEYS,'errors':0}
        p.terminate();assert p.wait(timeout=30)==0
        return report
    finally:
        if p.poll() is None:p.kill();p.wait()
def main():
    out=ROOT/'workload-matrix-results.json'
    report={'sha':os.getenv('GITHUB_SHA','local'),'scope':'small isolated CI changed-write matrix, not NVMe acceptance',
        'workers':WORKERS,'keys':KEYS*WORKERS,'payload_bytes':SIZE,'read_ratio':.8,'complete':False,'cases':[]}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for mode,policy in [('disk','write-allocate'),('hybrid','write-allocate'),('hybrid','read-fill')]:
                for distribution in ('uniform','hot80'):
                    for pipeline in (1,16):
                        case=run(pathlib.Path(tmp)/f'{mode}-{policy}-{distribution}-{pipeline}.redb',mode,policy,distribution,pipeline)
                        report['cases'].append(case);out.write_text(json.dumps(report,indent=2)+'\n')
        report['complete']=True;print(json.dumps(report,indent=2))
    except Exception as e:
        report['error']=str(e);raise
    finally:out.write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()

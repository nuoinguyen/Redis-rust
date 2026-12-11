"""Isolated TTL update and page-cache sensitivity experiment.
No production endpoint; configured cache budget is not measured residency.
Process VmHWM, if available, excludes kernel filesystem cache. CI timings
are observational, not fixed latency thresholds or NVMe acceptance.
"""
import concurrent.futures,hashlib,json,os,pathlib,subprocess,tempfile,time
from support import BIN,Client,start
from performance.workload_matrix import quantile
ROOT=pathlib.Path(__file__).resolve().parents[2]
MIB=1024*1024
WORKERS=4
KEYS=8
ROUNDS=16

def value(w,k):
    seed=hashlib.sha256(f'{w}:{k}'.encode()).digest()
    return seed*(MIB//32)

def key(w,k):return f'ttl:{w}:{k}'

def connect(port):
    c=Client(port);c.s.settimeout(30)
    if c.cmd('AUTH','test-only')!=b'OK':
        c.close();raise RuntimeError('authentication failed')
    return c

def info(port):
    with connect(port) as c:
        return {k.decode():int(v) for k,v in (line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line) if v.isdigit()}

def page_eviction_delta(before,after):
    available=before['page_cache_metrics_available']
    assert available in (0,1) and after['page_cache_metrics_available']==available
    if not available:
        assert 'page_cache_evictions' not in before and 'page_cache_evictions' not in after
        return None
    delta=after['page_cache_evictions']-before['page_cache_evictions']
    assert delta>=0
    return delta

def rss_high_water(pid):
    try:
        for line in pathlib.Path(f'/proc/{pid}/status').read_text().splitlines():
            if line.startswith('VmHWM:'):
                return int(line.split()[1])*1024
    except (OSError,ValueError,IndexError):
        pass
    return None

def phase(worker,port):
    def execute(w):
        with connect(port) as c:return worker(w,c)
    begin=time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        rows=list(pool.map(execute,range(WORKERS)))
    seconds=time.perf_counter()-begin
    samples=[ms for row in rows for ms in row]
    return {'operations':len(samples),'seconds':seconds,'ops_per_sec':len(samples)/seconds,
            'p50_ms':quantile(samples,.5),'p95_ms':quantile(samples,.95),'p99_ms':quantile(samples,.99)}

def run(path,mode,page):
    opts={'RUSTCACHE_PAGE_CACHE_MB':str(page),'RUSTCACHE_HOT_CACHE_MB':'16',
          'RUSTCACHE_L1_WRITE_POLICY':'read-fill','RUSTCACHE_DISK_EVICTION':'noeviction',
          'RUSTCACHE_GROUP_COMMIT_US':'0','RUSTCACHE_CLEANUP_MS':'60000',
          'RUSTCACHE_MAX_CONNECTIONS':'8','RUSTCACHE_CONNECTION_BUDGET_MB':'256',
          'RUSTCACHE_MAX_WORK':'8','RUSTCACHE_ACTIVE_REQUEST_BUDGET_MB':'128',
          'RUSTCACHE_MEMORY_BUDGET_MB':'320'}
    p,port=start(path,mode,64,opts)
    try:
        with connect(port) as c:
            for w in range(WORKERS):
                for k in range(KEYS):
                    assert c.cmd('SET',key(w,k),value(w,k))==b'OK'
        before=info(port)
        assert before['page_cache_configured_bytes']==page*MIB
        assert before['l1_capacity_bytes']==(16*MIB if mode=='hybrid' else 0)
        assert before['l1_entries']==0
        assert before['request_slot_limit']==WORKERS
        assert before['planned_memory_mb']==64+8+page+(16 if mode=='hybrid' else 0)+128
        assert before['memory_budget_mb']==320
        def ttl_worker(w,c):
            lat=[]
            for r in range(ROUNDS):
                k=key(w,r%KEYS)
                for cmd in (('PEXPIRE',k,600000),('PERSIST',k)):
                    begin=time.perf_counter_ns()
                    assert c.cmd(*cmd)==1,cmd
                    lat.append((time.perf_counter_ns()-begin)/1e6)
            return lat
        ttl=phase(ttl_worker,port)
        after_ttl=info(port)
        assert ttl['operations']==2*WORKERS*ROUNDS
        for metric in ('expiry_only_commits','metadata_mutations','commit_attempts'):
            assert after_ttl[metric]-before[metric]==ttl['operations'],metric
        for metric in ('l1_misses','l1_hits','l1_entries','logical_bytes','commit_errors','request_admission_rejections','response_timeouts'):
            assert after_ttl[metric]==before[metric],metric
        ttl['page_cache_evictions']=page_eviction_delta(before,after_ttl)
        ttl['process_peak_rss_bytes']=rss_high_water(p.pid)
        def read_worker(w,c):
            lat=[]
            # Repeated deterministic reads of a hot subset and full scan.
            for r in range(ROUNDS*2):
                k=r%2 if r%4!=3 else (r//4)%KEYS
                expected=value(w,k)
                begin=time.perf_counter_ns()
                actual=c.cmd('GET',key(w,k))
                lat.append((time.perf_counter_ns()-begin)/1e6)
                assert actual==expected
            return lat
        reads=phase(read_worker,port)
        after_read=info(port)
        hits=after_read['l1_hits']-after_ttl['l1_hits']
        misses=after_read['l1_misses']-after_ttl['l1_misses']
        assert hits+misses==reads['operations']
        assert all(after_read[k]==before[k] for k in ('commit_errors','request_admission_rejections','response_timeouts','logical_bytes'))
        reads['page_cache_evictions']=page_eviction_delta(after_ttl,after_read)
        reads['l1_hit_ratio']=hits/reads['operations']
        reads['process_peak_rss_bytes']=rss_high_water(p.pid)
        with connect(port) as c:
            for w in range(WORKERS):
                for k in range(KEYS):
                    assert c.cmd('GET',key(w,k))==value(w,k)
                    assert c.cmd('TTL',key(w,k))==-1
        p.terminate();assert p.wait(timeout=30)==0
        result=subprocess.run([str(BIN),'--check'],env={**os.environ,'RUSTCACHE_DB':str(path)},capture_output=True,text=True,check=True,timeout=60)
        assert 'integrity=ok' in result.stdout and f'entries={WORKERS*KEYS} ' in result.stdout and 'ttl_entries=0 ' in result.stdout,result.stdout
        st=path.stat()
        return {'mode':mode,'page_cache_mib':page,'configured_page_bytes':before['page_cache_configured_bytes'],
                'planned_memory_mib':before['planned_memory_mb'],'page_cache_metrics_available':bool(before['page_cache_metrics_available']),'ttl':ttl,'reads':reads,
                'file_length_bytes':st.st_size,'allocated_file_bytes':st.st_blocks*512 if hasattr(st,'st_blocks') else None,
                'logical_bytes':before['logical_bytes'],'verified_records':WORKERS*KEYS,'integrity':result.stdout.strip()}
    finally:
        if p.poll() is None:p.kill();p.wait()

def main():
    output=ROOT/'ttl-page-matrix-results.json'
    report={'sha':os.getenv('GITHUB_SHA','local'),'scope':'isolated TTL/read page-cache sensitivity; no hardware acceptance',
            'workers':WORKERS,'payload_bytes':MIB,'keys':KEYS*WORKERS,'complete':False,'cases':[]}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for mode in ('disk','hybrid'):
                for page in (8,32,64):
                    report['cases'].append(run(pathlib.Path(tmp)/f'{mode}-{page}.redb',mode,page))
                    output.write_text(json.dumps(report,indent=2)+'\n')
        report['complete']=True;print(json.dumps(report,indent=2))
    except Exception as e:
        report['error']=str(e);raise
    finally:output.write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()

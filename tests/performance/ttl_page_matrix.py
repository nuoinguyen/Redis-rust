"""Isolated TTL update and page-cache sensitivity experiment.
No production endpoint; configured cache budget is not measured residency.
Process VmHWM, if available, excludes kernel filesystem cache. CI timings
are observational, not fixed latency thresholds or NVMe acceptance.
"""
import argparse,concurrent.futures,hashlib,json,os,pathlib,subprocess,tempfile,time
from support import BIN,Client,start,init_v2
from performance.workload_matrix import quantile
ROOT=pathlib.Path(__file__).resolve().parents[2]
MIB=1024*1024
WORKERS=4
KEYS=8
ROUNDS=16

def value(w,k,revision=0):
    seed=hashlib.sha256((f'{w}:{k}' if revision==0 else f'{w}:{k}:{revision}').encode()).digest()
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

IO_FIELDS=('read_bytes','write_bytes','cancelled_write_bytes')
def parse_process_io(raw):
    rows={}
    for line in raw.splitlines():
        k,sep,v=line.partition(':')
        if k not in IO_FIELDS:continue
        if not sep or k in rows or not v.strip().isascii() or not v.strip().isdigit():
            raise ValueError('invalid process I/O counter: '+k)
        rows[k]=int(v)
    if set(rows)!=set(IO_FIELDS):raise ValueError('incomplete process I/O counters')
    return rows

def process_io(p):
    if p.poll() is not None:raise RuntimeError('benchmark server exited')
    try:
        raw=pathlib.Path(f'/proc/{p.pid}/io').read_text()
    except OSError:
        return None
    # Malformed counters are not equivalent to unsupported /proc.
    return parse_process_io(raw)

def io_delta(before,after):
    if before is None or after is None:return None
    delta={k:after[k]-before[k] for k in IO_FIELDS}
    if any(v<0 for v in delta.values()):raise ValueError('process I/O counter regressed')
    return delta

def record_io(row,before,after,write_payload=0):
    delta=io_delta(before,after)
    row.update(process_io_before=before,process_io_after=after,process_io_delta=delta,
               write_payload_bytes=write_payload,
               process_write_io_to_payload_ratio=(delta['write_bytes']/write_payload if delta is not None and write_payload else None))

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

def server_options(page,storage_format,environ):
    # start() replaces these settings itself with disposable test values.
    # Removing them through extra would erase those safe defaults.
    owned={'RUSTCACHE_ADDR','RUSTCACHE_DB','RUSTCACHE_MODE','RUSTCACHE_PASSWORD','RUSTCACHE_LOGICAL_QUOTA_MB'}
    opts={k:None for k in environ if k.startswith('RUSTCACHE_') and k not in owned}
    opts.update({'RUSTCACHE_PAGE_CACHE_MB':str(page),'RUSTCACHE_HOT_CACHE_MB':'16',
          'RUSTCACHE_L1_WRITE_POLICY':'read-fill','RUSTCACHE_DISK_EVICTION':'noeviction',
          'RUSTCACHE_GROUP_COMMIT_US':'0','RUSTCACHE_CLEANUP_MS':'60000',
          'RUSTCACHE_MAX_CONNECTIONS':'8','RUSTCACHE_CONNECTION_BUDGET_MB':'256',
          'RUSTCACHE_MAX_WORK':'8','RUSTCACHE_ACTIVE_REQUEST_BUDGET_MB':'128',
          'RUSTCACHE_MEMORY_BUDGET_MB':'320','RUSTCACHE_STORAGE_FORMAT':storage_format}
    )
    return opts

def run(path,mode,page,storage_format='v1',require_metrics=False,changed_writes=False,require_io=False):
    opts=server_options(page,storage_format,os.environ)
    if storage_format=='v2':init_v2(path)
    p,port=start(path,mode,64,opts)
    try:
        with connect(port) as c:
            for w in range(WORKERS):
                for k in range(KEYS):
                    assert c.cmd('SET',key(w,k),value(w,k))==b'OK'
        before=info(port)
        assert before['storage_format_version']==int(storage_format[1:])
        if require_metrics:assert before['page_cache_metrics_available']==1,'instrumented binary required'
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
        io_before=process_io(p)
        ttl=phase(ttl_worker,port)
        io_after_ttl=process_io(p)
        record_io(ttl,io_before,io_after_ttl)
        if require_io:assert ttl['process_io_delta'] is not None,'process I/O sampling required'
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
        io_before_read=process_io(p)
        reads=phase(read_worker,port)
        io_after_read=process_io(p)
        record_io(reads,io_before_read,io_after_read)
        if require_io:assert reads['process_io_delta'] is not None,'process I/O sampling required'
        after_read=info(port)
        hits=after_read['l1_hits']-after_ttl['l1_hits']
        misses=after_read['l1_misses']-after_ttl['l1_misses']
        assert hits+misses==reads['operations']
        assert all(after_read[k]==before[k] for k in ('commit_errors','request_admission_rejections','response_timeouts','logical_bytes'))
        reads['page_cache_evictions']=page_eviction_delta(after_ttl,after_read)
        reads['l1_hit_ratio']=hits/reads['operations']
        reads['process_peak_rss_bytes']=rss_high_water(p.pid)
        writes=None
        after_write=None
        if changed_writes:
            def write_worker(w,c):
                lat=[]
                for r in range(ROUNDS):
                    k=r%KEYS;revision=r//KEYS+1
                    payload=value(w,k,revision)
                    begin=time.perf_counter_ns()
                    assert c.cmd('SET',key(w,k),payload)==b'OK'
                    lat.append((time.perf_counter_ns()-begin)/1e6)
                return lat
            io_before_write=process_io(p)
            writes=phase(write_worker,port)
            io_after_write=process_io(p)
            record_io(writes,io_before_write,io_after_write,writes['operations']*MIB)
            if require_io:assert writes['process_io_delta'] is not None,'process I/O sampling required'
            after_write=info(port)
            assert writes['operations']==WORKERS*ROUNDS
            assert after_write['commit_attempts']-after_read['commit_attempts']==writes['operations']
            assert all(after_write[k]==before[k] for k in ('commit_errors','request_admission_rejections','response_timeouts','logical_bytes'))
            writes['page_cache_evictions']=page_eviction_delta(after_read,after_write)
            writes['process_peak_rss_bytes']=rss_high_water(p.pid)
        revision=ROUNDS//KEYS if changed_writes else 0
        with connect(port) as c:
            for w in range(WORKERS):
                for k in range(KEYS):
                    assert c.cmd('GET',key(w,k))==value(w,k,revision)
                    assert c.cmd('TTL',key(w,k))==-1
        p.terminate();assert p.wait(timeout=30)==0
        offline_env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
        offline_env.update(RUSTCACHE_DB=str(path),RUSTCACHE_STORAGE_FORMAT=storage_format,RUSTCACHE_PAGE_CACHE_MB=str(page))
        result=subprocess.run([str(BIN),'--check'],env=offline_env,capture_output=True,text=True,check=True,timeout=60)
        assert 'integrity=ok' in result.stdout and f'entries={WORKERS*KEYS} ' in result.stdout and 'ttl_entries=0 ' in result.stdout,result.stdout
        recovered=0
        if changed_writes:
            p,port=start(path,mode,64,opts)
            with connect(port) as c:
                for w in range(WORKERS):
                    for k in range(KEYS):
                        assert c.cmd('GET',key(w,k))==value(w,k,revision)
                        assert c.cmd('TTL',key(w,k))==-1
                        recovered+=1
            p.terminate();assert p.wait(timeout=30)==0
        st=path.stat()
        return {'storage_format':storage_format,'mode':mode,'page_cache_mib':page,'configured_page_bytes':before['page_cache_configured_bytes'],
                'planned_memory_mib':before['planned_memory_mb'],'page_cache_metrics_available':bool(before['page_cache_metrics_available']),'ttl':ttl,'reads':reads,'changed_writes':writes,'recovered_records':recovered if changed_writes else None,
                'file_length_bytes':st.st_size,'allocated_file_bytes':st.st_blocks*512 if hasattr(st,'st_blocks') else None,
                'logical_bytes':before['logical_bytes'],'verified_records':WORKERS*KEYS,'integrity':result.stdout.strip(),
                'telemetry':{'before':before,'after_ttl':after_ttl,'after_read':after_read,'after_write':after_write}}
    finally:
        if p.poll() is None:p.kill();p.wait()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--storage-format',choices=('v1','v2'),default='v1')
    parser.add_argument('--require-page-metrics',action='store_true')
    parser.add_argument('--changed-writes',action='store_true')
    parser.add_argument('--require-process-io',action='store_true')
    parser.add_argument('--output',type=pathlib.Path,default=ROOT/'ttl-page-matrix-results.json')
    args=parser.parse_args()
    output=args.output
    with BIN.open('rb') as executable:binary_digest=hashlib.file_digest(executable,'sha256').hexdigest()
    report={'sha':os.getenv('GITHUB_SHA','local'),'binary_sha256':binary_digest,'storage_format':args.storage_format,
            'require_page_metrics':args.require_page_metrics,'changed_writes':args.changed_writes,'require_process_io':args.require_process_io,
            'scope':'isolated TTL/read/optional changed-write page-cache sensitivity; process I/O only, no hardware acceptance',
            'workers':WORKERS,'payload_bytes':MIB,'keys':KEYS*WORKERS,'complete':False,'cases':[]}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for mode in ('disk','hybrid'):
                for page in (8,32,64):
                    report['cases'].append(run(pathlib.Path(tmp)/f'{mode}-{page}.redb',mode,page,args.storage_format,args.require_page_metrics,args.changed_writes,args.require_process_io))
                    output.write_text(json.dumps(report,indent=2)+'\n')
        report['complete']=True;print(json.dumps(report,indent=2))
    except Exception as e:
        report['error']=str(e);raise
    finally:output.write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()

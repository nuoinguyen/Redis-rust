"""Bounded storage growth and reuse experiment on disposable files.

Two payload sizes straddling a possible allocation boundary, identical writes,
changed writes, deletions, refills and offline compaction. No fixed performance
threshold on CI, no claim of SSD device write amplification.
"""
import hashlib,json,os,pathlib,subprocess,tempfile,time
from support import BIN,Client,start
ROOT=pathlib.Path(__file__).resolve().parents[2]
MIB=1024*1024
N=16

def payload(i,revision,size):
    digest=hashlib.sha256(f'{i}:{revision}'.encode()).digest()
    return (digest*((size+31)//32))[:size]

def snapshot(path,client,phase,elapsed):
    info=dict(line.split(b':',1) for line in client.cmd('INFO').splitlines() if b':' in line)
    stat=path.stat()
    logical=int(info[b'logical_bytes'])
    allocated=getattr(stat,'st_blocks',None)
    return {'phase':phase,'seconds':elapsed,'logical_bytes':logical,
            'file_length_bytes':stat.st_size,'allocated_file_bytes':None if allocated is None else allocated*512,
            'commit_attempts':int(info[b'commit_attempts'])}

def stop(p):
    p.terminate()
    assert p.wait(timeout=30)==0

def offline(path,flag):
    result=subprocess.run([str(BIN),flag],env={**os.environ,'RUSTCACHE_DB':str(path)},
                          check=True,capture_output=True,text=True,timeout=120)
    return result.stdout.strip()

def run_case(path,size):
    out={'payload_bytes':size,'records':N,'phases':[],'complete':False}
    expected={}
    p,port=start(path,'disk',128,{'RUSTCACHE_CLEANUP_MS':'60000','RUSTCACHE_DISK_EVICTION':'noeviction',
                                   'RUSTCACHE_GROUP_COMMIT_US':'0','RUSTCACHE_DISK_RESERVE_MB':'0'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            def measure(phase,operation):
                begin=time.monotonic();operation()
                out['phases'].append(snapshot(path,c,phase,time.monotonic()-begin))
            def put(i,revision):
                assert c.cmd('SET',f'key:{i}',payload(i,revision,size))==b'OK'
                expected[i]=revision
            def initial():
                for i in range(N):put(i,0)
                assert c.cmd('SET','ttl-key',b'binary\x00ttl','EX',600)==b'OK'
            def identical():
                for _ in range(3):
                    for i in range(N):put(i,0)
            def changed():
                for revision in range(1,4):
                    for i in range(N):put(i,revision)
            def remove():
                assert c.cmd('DEL',*(f'key:{i}' for i in range(0,N,2)))==N//2
                for i in range(0,N,2):del expected[i]
            def refill():
                for i in range(0,N,2):put(i,4)
            measure('initial',initial)
            measure('identical_overwrites',identical)
            measure('changed_overwrites',changed)
            measure('delete_half',remove)
            measure('refill',refill)
            assert len(expected)==N
            for i,revision in expected.items():assert c.cmd('GET',f'key:{i}')==payload(i,revision,size)
        stop(p)
    finally:
        if p.poll() is None:p.kill();p.wait()
    out['stats_before']=offline(path,'--storage-stats')
    before=path.stat()
    out['compaction']=offline(path,'--compact')
    assert 'integrity=ok' in out['compaction']
    out['stats_after']=offline(path,'--storage-stats')
    after=path.stat()
    out['compaction_file_before_bytes']=before.st_size
    out['compaction_file_after_bytes']=after.st_size
    out['compaction_allocated_before_bytes']=getattr(before,'st_blocks',0)*512 if hasattr(before,'st_blocks') else None
    out['compaction_allocated_after_bytes']=getattr(after,'st_blocks',0)*512 if hasattr(after,'st_blocks') else None
    p,port=start(path,'disk',128,{'RUSTCACHE_CLEANUP_MS':'60000'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            for i,revision in expected.items():assert c.cmd('GET',f'key:{i}')==payload(i,revision,size)
            assert c.cmd('GET','ttl-key')==b'binary\x00ttl'
            assert 0<c.cmd('TTL','ttl-key')<=600
        stop(p)
    finally:
        if p.poll() is None:p.kill();p.wait()
    out['verified_records']=N+1;out['complete']=True
    return out

def boundary_case(path,size,key_size):
    # Probe allocator boundaries while preserving v1 encoding. Fresh DB per
    # case, same record count and durability. No assumption of a threshold.
    count=4
    def key(i):
        prefix=f'{i:04d}'.encode()
        return prefix+b'k'*(key_size-len(prefix))
    p,port=start(path,'disk',128,{'RUSTCACHE_CLEANUP_MS':'60000','RUSTCACHE_GROUP_COMMIT_US':'0','RUSTCACHE_DISK_EVICTION':'noeviction'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            before=snapshot(path,c,'empty',0)
            begin=time.monotonic()
            for i in range(count):
                assert c.cmd('SET',key(i),payload(i,0,size))==b'OK'
            after=snapshot(path,c,'populated',time.monotonic()-begin)
            assert after['logical_bytes']==count*(key_size+size+8)
            for i in range(count):assert c.cmd('GET',key(i))==payload(i,0,size)
        stop(p)
    finally:
        if p.poll() is None:p.kill();p.wait()
    stats=offline(path,'--storage-stats')
    integrity=offline(path,'--check')
    assert 'integrity=ok' in integrity and f'entries={count} ' in integrity,integrity
    allocated=after['allocated_file_bytes']
    delta=None if allocated is None else allocated-before['allocated_file_bytes']
    return {'payload_bytes':size,'key_bytes':key_size,'encoded_value_bytes':size+8,
        'records':count,'before':before,'after':after,'allocated_delta_bytes':delta,
        'allocated_delta_per_logical_byte':None if delta is None else delta/after['logical_bytes'],
        'file_stats':stats,'integrity':integrity,'verified_records':count}

def main():
    output=ROOT/'storage-churn-results.json'
    report={'scope':'small CI storage reuse/compaction experiment, not hardware write amplification',
            'sha':os.getenv('GITHUB_SHA','local'),'complete':False,'cases':[],'boundary_cases':[]}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for size in (1000*1024,1024*1024):
                report['cases'].append(run_case(pathlib.Path(tmp)/f'{size}.redb',size))
                output.write_text(json.dumps(report,indent=2)+'\n')
            for key_size in (8,1024):
                for size in (1020*1024,1023*1024,1024*1024-16,1024*1024):
                    report['boundary_cases'].append(boundary_case(pathlib.Path(tmp)/f'boundary-{key_size}-{size}.redb',size,key_size))
                    output.write_text(json.dumps(report,indent=2)+'\n')
        report['complete']=True
        print(json.dumps(report,indent=2))
    except Exception as e:
        report['error']=str(e);raise
    finally:output.write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()

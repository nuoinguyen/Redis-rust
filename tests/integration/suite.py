from support import *

def run(path,mode):
    p,port=start(path,mode)
    try:
        with Client(port) as c:
            assert c.cmd('PING')[1].startswith(b'NOAUTH')
            assert c.cmd('AUTH','bad')[1].startswith(b'WRONGPASS')
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('PING')==b'PONG'
            assert c.cmd('COMMAND','COUNT')==len(c.cmd('COMMAND'))
            meta=c.cmd('COMMAND','INFO','GET','MSET','unimplemented')
            assert meta[0][:2]==[b'get',2] and meta[1][3:]==[1,-1,2] and meta[2] is None
            assert c.cmd('SET','key',b'a\x00b')==b'OK'
            assert c.cmd('GET','key')==b'a\x00b'
            assert c.cmd('SET','key','x','NX') is None
            assert c.cmd('SET','key','new','XX')==b'OK'
            assert c.cmd('SET','gone','v','PX',80)==b'OK';time.sleep(.15)
            assert c.cmd('GET','gone') is None and c.cmd('PTTL','gone')==-2
            assert c.cmd('SET','ttl','v','EX',60)==b'OK';assert c.cmd('PERSIST','ttl')==1;assert c.cmd('TTL','ttl')==-1
            c.s.sendall(c.frame('SET','count','0')+c.frame('GET','count'));assert c.read()==b'OK';assert c.read()==b'0'
            assert c.cmd('CLIENT','SETNAME','smoke')==b'OK';assert c.cmd('CLIENT','GETNAME')==b'smoke'
            assert c.cmd('SET','overflow',9223372036854775807)==b'OK';assert c.cmd('INCR','overflow')[0]=='error'
            assert c.cmd('MSET','a','b','c','d')==b'OK'
            assert c.cmd('MGET','a','absent','c')==[b'b',None,b'd']
            assert c.cmd('EXISTS','a','a','absent')==2
            assert c.cmd('DEL','a','a','absent')==1
            assert c.cmd('MSET','duplicate','first','duplicate','last')==b'OK'
            assert c.cmd('GET','duplicate')==b'last'
            assert c.cmd('SET','replace','v','PX',100)==b'OK'
            assert c.cmd('MSET','replace','new')==b'OK'
            assert c.cmd('TTL','replace')==-1
            def info():
                return dict(x.split(b':',1) for x in c.cmd('INFO').splitlines() if b':' in x)
            before=int(info()[b'expired_keys'])
            assert c.cmd('SET','unread','v','PX',50)==b'OK'
            for _ in range(50):
                if int(info()[b'expired_keys'])>before:break
                time.sleep(.05)
            else:raise AssertionError('active cleanup did not run')
            assert c.cmd('GET','unread') is None
            assert c.cmd('GET','replace')==b'new'
        def increment(_):
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                for _ in range(20):assert isinstance(c.cmd('INCR','count'),int)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:list(pool.map(increment,range(8)))
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK';assert c.cmd('GET','count')==b'160'
    finally:p.kill();p.wait()
    p,port=start(path,mode)
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK';assert c.cmd('GET','key')==b'new';assert c.cmd('GET','count')==b'160'
    finally:p.kill();p.wait()
    print(f'{mode}: PASS')

def quota_test(path):
    p,port=start(path,'disk',1)
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','base',b'x'*700000)==b'OK'
            assert c.cmd('MSET','a',b'y'*200000,'b',b'z'*200000)[0]=='error'
            assert c.cmd('MGET','a','b')==[None,None]
            assert c.cmd('GET','base')==b'x'*700000
            assert c.cmd('DEL','base')==1
            assert c.cmd('MSET','a',b'y'*200000,'b',b'z'*200000)==b'OK'
    finally:p.kill();p.wait()
    print('quota atomic rollback: PASS')
def eviction_test(path):
    p,port=start(path,'hybrid',1,{'RUSTCACHE_DISK_EVICTION':'allkeys-storage-order'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','victim',b'x'*700000)==b'OK'
            assert c.cmd('GET','victim')==b'x'*700000
            assert c.cmd('SET','new',b'y'*500000)==b'OK'
            assert c.cmd('MGET','victim','new')==[None,b'y'*500000]
            assert c.cmd('SET','too-big',b'z'*1200000)[0]=='error'
            assert c.cmd('GET','new')==b'y'*500000
            assert b'evicted_keys:1' in c.cmd('INFO')
    finally:p.kill();p.wait()
    print('atomic eviction and rollback: PASS')


def metrics_test(path):
    import urllib.request, urllib.error
    with socket.socket() as s:s.bind(('127.0.0.1',0));metrics_port=s.getsockname()[1]
    p,port=start(path,'disk',16,{'RUSTCACHE_METRICS_ADDR':f'127.0.0.1:{metrics_port}'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','key','value')==b'OK'
            assert c.cmd('GET','key')==b'value'
        url=f'http://127.0.0.1:{metrics_port}'
        with urllib.request.urlopen(url+'/metrics',timeout=5) as response:
            body=response.read()
            assert b'rustcache_logical_bytes 16' in body
            assert b'rustcache_physical_file_bytes ' in body
            assert b'rustcache_l1_misses_total ' in body
        try:urllib.request.urlopen(url+'/unknown',timeout=5)
        except urllib.error.HTTPError as e:assert e.code==404
        else:raise AssertionError('unknown metrics path accepted')
    finally:p.kill();p.wait()
    print('Prometheus endpoint: PASS')


def physical_guard_test(path):
    p,port=start(path,'disk',16)
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','existing',b'x'*1500000)==b'OK'
        p.terminate();assert p.wait(timeout=15)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    assert path.stat().st_size>=1024*1024
    p,port=start(path,'disk',16,{'RUSTCACHE_PHYSICAL_HIGH_WATER_MB':'1'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','new','no')[0]=='error'
            assert c.cmd('GET','existing')==b'x'*1500000
            assert c.cmd('GET','new') is None
            assert c.cmd('DEL','existing')==1
    finally:p.kill();p.wait()
    print('physical high-water guard: PASS')


def lfu_test(path):
    p,port=start(path,'hybrid',1,{'RUSTCACHE_DISK_EVICTION':'allkeys-lfu-approx'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            # The hot key sorts first, so storage-order eviction would remove it.
            assert c.cmd('MSET','a-hot',b'h'*350000,'z-cold',b'c'*350000)==b'OK'
            for _ in range(40):assert c.cmd('GET','a-hot')==b'h'*350000
            result=c.cmd('SET','new',b'n'*500000)
            assert result==b'OK',result
            assert c.cmd('MGET','a-hot','z-cold')==[b'h'*350000,None]
            assert c.cmd('GET','new')==b'n'*500000
            assert b'lfu_tracking_bytes:16384' in c.cmd('INFO')
            assert c.cmd('SET','too-big',b'x'*1200000)[0]=='error'
            assert c.cmd('MGET','a-hot','new')==[b'h'*350000,b'n'*500000]
    finally:p.kill();p.wait()
    print('bounded approximate LFU: PASS')


def disk_reserve_test(path):
    if os.name!='posix':return
    p,port=start(path,'hybrid',16)
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('MSET','keep','old','remove','yes')==b'OK'
        p.terminate();assert p.wait(timeout=15)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    p,port=start(path,'hybrid',16,{'RUSTCACHE_DISK_RESERVE_MB':str(2**40),'RUSTCACHE_GROUP_COMMIT_US':'1000'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            for args in [('SET','keep','new'),('MSET','keep','new','absent','x')]:
                r=c.cmd(*args);assert r[0]=='error' and b'reserve' in r[1],r
            assert c.cmd('MGET','keep','absent')==[b'old',None]
            assert c.cmd('DEL','remove')==1
            info=dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
            assert info[b'disk_space_valid']==b'1'
            assert int(info[b'disk_reserve_rejections'])==2
            assert int(info[b'disk_available_bytes'])<=int(info[b'disk_total_bytes'])
    finally:p.kill();p.wait()
    print('filesystem reserve admission and recovery operations: PASS')

def metadata_and_batch_read_test(path):
    p,port=start(path,'hybrid',32,{'RUSTCACHE_L1_WRITE_POLICY':'read-fill','RUSTCACHE_CLEANUP_MS':'60000'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            def info():return dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
            big=b'x'*(4*1024*1024)
            assert c.cmd('SET','a',big)==b'OK'
            assert c.cmd('SET','b',b'y'*65536,'EX',600)==b'OK'
            assert c.cmd('SET','empty',b'')==b'OK'
            assert c.cmd('SET','expired','v','PX',10)==b'OK'
            time.sleep(.03)
            before=info()
            assert c.cmd('TYPE','a')==b'string'
            assert c.cmd('TTL','a')==-1
            assert 0<c.cmd('PTTL','b')<=600000
            assert c.cmd('TYPE','expired')==b'none'
            assert c.cmd('TTL','missing')==-2
            after=info()
            assert int(after[b'metadata_reads'])-int(before[b'metadata_reads'])==5
            assert int(after[b'metadata_disk_reads'])-int(before[b'metadata_disk_reads'])==5
            assert after[b'l1_entries']==before[b'l1_entries']==b'0'
            assert after[b'l1_misses']==before[b'l1_misses']
            assert c.cmd('MGET','a','missing','b','b','expired','empty')==[big,None,b'y'*65536,b'y'*65536,None,b'']
            batch=info()
            assert int(batch[b'mget_disk_batches'])-int(after[b'mget_disk_batches'])==1
            assert int(batch[b'mget_disk_keys'])-int(after[b'mget_disk_keys'])==6
            assert c.cmd('MGET','a','a')==[big,big]
            assert c.cmd('MGET','a','a','b')[0]=='error'
            assert c.cmd('PING')==b'PONG'
            assert c.cmd('GET','b')==b'y'*65536
            assert c.cmd('GET','expired') is None
            assert c.cmd('MGET','expired','missing','expired','missing')==[None]*4
            assert c.cmd('MSET','b','new','empty','replaced')==b'OK'
            assert c.cmd('MGET','b','empty','missing','b')==[b'new',b'replaced',None,b'new']
    finally:p.kill();p.wait()
    print('metadata-only and bounded snapshot MGET: PASS')

def conditional_metadata_write_test(path):
    p,port=start(path,'hybrid',8,{'RUSTCACHE_L1_WRITE_POLICY':'read-fill','RUSTCACHE_HOT_CACHE_MB':'8','RUSTCACHE_CLEANUP_MS':'60000'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            def info():return {k:int(v) for k,v in (line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line) if v.isdigit()}
            big=b'\x00x'*(2*1024*1024)
            assert c.cmd('SET','cold',big,'EX',600)==b'OK'
            ttl=c.cmd('PTTL','cold')
            before=info()
            assert c.cmd('SET','cold','no','NX') is None
            assert c.cmd('SETNX','cold','no')==0
            assert c.cmd('SET','missing','no','XX') is None
            assert c.cmd('SET','cold','bad','NX','XX')[0]=='error'
            assert c.cmd('SET','cold','bad','EX',0)[0]=='error'
            after=info()
            assert after[b'commit_attempts']==before[b'commit_attempts']
            assert after[b'l1_misses']==before[b'l1_misses']
            assert after[b'l1_entries']==0
            assert after[b'metadata_mutations']-before[b'metadata_mutations']==5
            assert c.cmd('SET','cold','new','XX','KEEPTTL')==b'OK'
            assert 0<c.cmd('PTTL','cold')<=ttl
            assert info()[b'l1_entries']==0
            assert c.cmd('GET','cold')==b'new'
            assert c.cmd('SET','cold','updated','XX')==b'OK'
            assert c.cmd('TTL','cold')==-1
            assert c.cmd('GET','cold')==b'updated'
            assert c.cmd('PSETEX','expired',10,'old')==b'OK'
            time.sleep(.03)
            assert c.cmd('SET','expired','no','XX') is None
            assert c.cmd('SET','expired','yes','NX','KEEPTTL')==b'OK'
            assert c.cmd('TTL','expired')==-1
            assert c.cmd('SETEX','quota',600,big)==b'OK'
            assert c.cmd('SET','quota2',big,'NX')[0]=='error'
            assert c.cmd('GET','quota2') is None
            assert c.cmd('GET','quota')==big
        p.terminate();assert p.wait(timeout=30)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    p,port=start(path,'disk',8)
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('GET','cold')==b'updated'
            assert c.cmd('GET','expired')==b'yes'
            assert c.cmd('GET','quota')==big
            assert c.cmd('GET','quota2') is None
            assert 0<c.cmd('TTL','quota')<=600
    finally:p.kill();p.wait()
    print('metadata conditional writes, quota, TTL and restart: PASS')

def expiry_mutation_test(path):
    opts={'RUSTCACHE_L1_WRITE_POLICY':'read-fill','RUSTCACHE_HOT_CACHE_MB':'8','RUSTCACHE_CLEANUP_MS':'60000'}
    p,port=start(path,'hybrid',16,opts)
    big=b'\x00z'*(2*1024*1024)
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            def info():return {k:int(v) for k,v in (line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line) if v.isdigit()}
            assert c.cmd('SET','cold',big)==b'OK'
            before=info()
            assert c.cmd('PERSIST','cold')==0
            assert c.cmd('EXPIRE','absent',600)==0
            assert c.cmd('PEXPIRE','cold','invalid')[0]=='error'
            assert info()[b'commit_attempts']==before[b'commit_attempts']
            assert c.cmd('EXPIRE','cold',600)==1
            assert c.cmd('PEXPIRE','cold',300000)==1
            assert 0<c.cmd('PTTL','cold')<=300000
            assert c.cmd('PERSIST','cold')==1
            after=info()
            assert after[b'logical_bytes']==before[b'logical_bytes']
            assert after[b'expiry_only_commits']-before[b'expiry_only_commits']==3
            assert after[b'l1_misses']==before[b'l1_misses']
            assert after[b'l1_entries']==0
            assert c.cmd('GET','cold')==big
            assert c.cmd('EXPIRE','cold',600)==1
            assert 0<c.cmd('TTL','cold')<=600
            assert c.cmd('GET','cold')==big
            assert c.cmd('SET','remove',big)==b'OK'
            assert c.cmd('PEXPIRE','remove',0)==1
            assert c.cmd('GET','remove') is None
        p.terminate();assert p.wait(timeout=30)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    p,port=start(path,'disk',16)
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('GET','cold')==big
            assert 0<c.cmd('TTL','cold')<=600
            assert c.cmd('GET','remove') is None
    finally:p.kill();p.wait()
    print('expiry-only mutation, cold/hot coherence and restart: PASS')

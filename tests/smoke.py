"""RESP2 acceptance smoke tests. Run after cargo build. No external dependencies."""
import concurrent.futures, os, pathlib, socket, subprocess, tempfile, time
BIN = pathlib.Path(os.environ.get('RUSTCACHE_BIN','target/debug/rustcache')).resolve()
class Client:
    def __init__(self, port):
        self.s=socket.create_connection(('127.0.0.1',port),timeout=5); self.f=self.s.makefile('rb')
    def close(self): self.f.close(); self.s.close()
    def __enter__(self): return self
    def __exit__(self,*_): self.close()
    @staticmethod
    def frame(*args):
        vals=[v if isinstance(v,bytes) else str(v).encode() for v in args]
        return b'*%d\r\n'%len(vals)+b''.join(b'$%d\r\n'%len(v)+v+b'\r\n' for v in vals)
    def read(self):
        line=self.f.readline(); assert line.endswith(b'\r\n'),line
        kind,data=line[:1],line[1:-2]
        if kind==b'+':return data
        if kind==b'-':return ('error',data)
        if kind==b':':return int(data)
        if kind==b'*':return [self.read() for _ in range(int(data))]
        if kind==b'$':
            n=int(data)
            if n==-1:return None
            value=self.f.read(n); assert self.f.read(2)==b'\r\n'; return value
        raise AssertionError(line)
    def cmd(self,*args):self.s.sendall(self.frame(*args));return self.read()

def start(path,mode,quota=16,extra=None):
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    env={**os.environ,'RUSTCACHE_ADDR':f'127.0.0.1:{port}','RUSTCACHE_DB':str(path),'RUSTCACHE_MODE':mode,'RUSTCACHE_PASSWORD':'test-only','RUSTCACHE_HOT_CACHE_MB':'1','RUSTCACHE_PAGE_CACHE_MB':'8','RUSTCACHE_LOGICAL_QUOTA_MB':str(quota),'RUSTCACHE_CLEANUP_MS':'50'}
    env.update(extra or {})
    p=subprocess.Popen([str(BIN)],env=env)
    for _ in range(100):
        if p.poll() is not None:raise RuntimeError(f'server exited {p.returncode}')
        try:
            with Client(port) as c: pass
            return p,port
        except OSError:time.sleep(.05)
    p.kill();p.wait();raise RuntimeError('server startup timeout')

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

def maintenance_test(path):
    p,port=start(path,'hybrid')
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','keep',b'binary\x00value','EX',600)==b'OK'
            assert c.cmd('SET','plain','v')==b'OK'
            for i in range(16):assert c.cmd('SET',f'delete:{i}',b'x'*65536)==b'OK'
            assert c.cmd('DEL',*(f'delete:{i}' for i in range(16)))==16
        p.terminate();assert p.wait(timeout=15)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    env={**os.environ,'RUSTCACHE_DB':str(path)}
    for flag in ('--check','--compact','--check'):
        result=subprocess.run([str(BIN),flag],env=env,check=True,capture_output=True,timeout=60)
        assert b'integrity=ok' in result.stdout and b'entries=2' in result.stdout and b'ttl_entries=1' in result.stdout,result.stdout
    p,port=start(path,'disk')
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('GET','keep')==b'binary\x00value'
            assert 0<c.cmd('TTL','keep')<=600
            assert c.cmd('GET','plain')==b'v'
    finally:p.kill();p.wait()
    print('offline integrity and compaction: PASS')

def concurrent_snapshot_test(path):
    p,port=start(path,'hybrid',16,{'RUSTCACHE_DISK_EVICTION':'allkeys-storage-order'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('MSET','left','0','right','0')==b'OK'
        def writer(n):
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                for i in range(30):
                    v=f'{n}:{i}'
                    assert c.cmd('MSET','left',v,'right',v)==b'OK'
        def reader(_):
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                for _ in range(100):
                    x,y=c.cmd('MGET','left','right')
                    assert x==y and x is not None,(x,y)
                    assert c.cmd('GET','left') is not None
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures=[pool.submit(writer,n) for n in range(3)]+[pool.submit(reader,n) for n in range(5)]
            for f in futures:f.result(timeout=60)
    finally:p.kill();p.wait()
    print('concurrent atomic snapshots: PASS')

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

def pressure_and_frame_test(root):
    sample=root/'memory.current'
    sample.write_text('1048576')
    p,port=start(root/'pressure.redb','hybrid',16,{
        'RUSTCACHE_MEMORY_SAMPLE_FILE':str(sample),'RUSTCACHE_MEMORY_HIGH_MB':'4',
        'RUSTCACHE_MEMORY_LOW_MB':'2','RUSTCACHE_FRAME_TIMEOUT_MS':'400'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','victim','value')==b'OK'
            def wait_state(expected):
                for _ in range(100):
                    if b'memory_pressure_blocked:'+str(expected).encode() in c.cmd('INFO'):return
                    time.sleep(.05)
                raise AssertionError('pressure state did not change')
            sample.write_text(str(5*1024*1024));wait_state(1)
            assert c.cmd('SET','blocked','no')[0]=='error'
            assert c.cmd('GET','victim')[0]=='error'
            assert c.cmd('PING')==b'PONG'
            assert c.cmd('DEL','victim')==1
            sample.write_text(str(3*1024*1024));time.sleep(.5);wait_state(1)
            sample.write_text(str(2*1024*1024));wait_state(0)
            assert c.cmd('GET','blocked') is None
            assert c.cmd('SET','ok','yes')==b'OK'
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            c.s.sendall(c.frame(b'a'*20)[:-21])
            time.sleep(.15);c.s.sendall(b'b')
            time.sleep(.15);c.s.sendall(b'c')
            time.sleep(.35)
            try:assert c.s.recv(1)==b''
            except ConnectionResetError:pass
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('GET','ok')==b'yes'
    finally:p.kill();p.wait()
    print('memory pressure and frame deadline: PASS')

def lfu_test(path):
    p,port=start(path,'hybrid',1,{'RUSTCACHE_DISK_EVICTION':'allkeys-lfu-approx'})
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            # The hot key sorts first, so storage-order eviction would remove it.
            assert c.cmd('MSET','a-hot',b'h'*350000,'z-cold',b'c'*350000)==b'OK'
            for _ in range(40):assert c.cmd('GET','a-hot')==b'h'*350000
            assert c.cmd('SET','new',b'n'*500000)==b'OK'
            assert c.cmd('MGET','a-hot','z-cold')==[b'h'*350000,None]
            assert c.cmd('GET','new')==b'n'*500000
            assert b'lfu_tracking_bytes:16384' in c.cmd('INFO')
            assert c.cmd('SET','too-big',b'x'*1200000)[0]=='error'
            assert c.cmd('MGET','a-hot','new')==[b'h'*350000,b'n'*500000]
    finally:p.kill();p.wait()
    print('bounded approximate LFU: PASS')

def group_commit_test(path):
    opts={'RUSTCACHE_GROUP_COMMIT_US':'5000'}
    p,port=start(path,'hybrid',2,opts)
    try:
        def writer(n):
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                for i in range(12):
                    key=f'group:{n}:{i}'
                    assert c.cmd('SET',key,'value')==b'OK'
                    assert c.cmd('GET',key)==b'value'
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(writer,range(8)))
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            info=dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
            assert int(info[b'group_writes'])==96
            assert 0<int(info[b'group_commits'])<=96
            assert c.cmd('SET','condition','x','NX')==b'OK'
            assert c.cmd('SET','condition','y','NX') is None
            assert c.cmd('MSET','a','1','b','2')==b'OK'
            assert c.cmd('MGET','a','b')==[b'1',b'2']
        p.terminate();assert p.wait(timeout=30)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    p,port=start(path,'disk',2,opts)
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            for n in range(8):
                for i in range(12):assert c.cmd('GET',f'group:{n}:{i}')==b'value'
    finally:p.kill();p.wait()
    print('group commit concurrency and restart: PASS')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as temp:
        for mode in ('disk','hybrid'):run(pathlib.Path(temp)/f'{mode}.redb',mode)
        quota_test(pathlib.Path(temp)/'quota.redb')
        group_commit_test(pathlib.Path(temp)/'group.redb')
        eviction_test(pathlib.Path(temp)/'eviction.redb')
        lfu_test(pathlib.Path(temp)/'lfu.redb')
        metrics_test(pathlib.Path(temp)/'metrics.redb')
        maintenance_test(pathlib.Path(temp)/'maintenance.redb')
        concurrent_snapshot_test(pathlib.Path(temp)/'snapshot.redb')
        physical_guard_test(pathlib.Path(temp)/'physical.redb')
        pressure_and_frame_test(pathlib.Path(temp))
        p,port=start(pathlib.Path(temp)/'shutdown.redb','disk')
        try:
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                assert c.cmd('SET','durable','yes')==b'OK'
            p.terminate(); assert p.wait(timeout=15)==0
        finally:
            if p.poll() is None:p.kill();p.wait()
        p,port=start(pathlib.Path(temp)/'shutdown.redb','disk')
        try:
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                assert c.cmd('GET','durable')==b'yes'
        finally:p.kill();p.wait()
        print('SIGTERM restart: PASS')

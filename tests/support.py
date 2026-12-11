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
    def read(self,*,typed=False):
        # Preserve the original benchmark API by default. Differential
        # tests opt in to distinguish RESP types rather than just values.
        line=self.f.readline(); assert line.endswith(b'\r\n'),line
        kind,data=line[:1],line[1:-2]
        if kind==b'+':return ('simple',data) if typed else data
        if kind==b'-':return ('error',data)
        if kind==b':':
            n=int(data);return ('integer',n) if typed else n
        if kind==b'*':
            n=int(data);assert n>=-1,line
            if n==-1:return ('array',None) if typed else []
            items=[self.read(typed=typed) for _ in range(n)]
            return ('array',items) if typed else items
        if kind==b'

def init_v2(path,binary=BIN):
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    env.update(RUSTCACHE_DB=str(path),RUSTCACHE_STORAGE_FORMAT='v2',RUSTCACHE_PAGE_CACHE_MB='8')
    subprocess.run([str(binary),'--init-v2'],env=env,check=True,capture_output=True,timeout=60)

def start(path,mode,quota=16,extra=None):
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    env={**os.environ,'RUSTCACHE_ADDR':f'127.0.0.1:{port}','RUSTCACHE_DB':str(path),'RUSTCACHE_MODE':mode,'RUSTCACHE_PASSWORD':'test-only','RUSTCACHE_HOT_CACHE_MB':'1','RUSTCACHE_PAGE_CACHE_MB':'8','RUSTCACHE_LOGICAL_QUOTA_MB':str(quota),'RUSTCACHE_CLEANUP_MS':'50'}
    for k,v in (extra or {}).items():
        if v is None:env.pop(k,None)
        else:env[k]=v
    p=subprocess.Popen([str(BIN)],env=env)
    for _ in range(100):
        if p.poll() is not None:raise RuntimeError(f'server exited {p.returncode}')
        try:
            with Client(port) as c: pass
            return p,port
        except OSError:time.sleep(.05)
    p.kill();p.wait();raise RuntimeError('server startup timeout')

:
            n=int(data);assert n>=-1,line
            if n==-1:return ('bulk',None) if typed else None
            value=self.f.read(n)
            assert len(value)==n and self.f.read(2)==b'\r\n',line
            return ('bulk',value) if typed else value
        raise AssertionError(line)
    def cmd(self,*args,typed=False):
        self.s.sendall(self.frame(*args));return self.read(typed=typed)

def init_v2(path,binary=BIN):
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    env.update(RUSTCACHE_DB=str(path),RUSTCACHE_STORAGE_FORMAT='v2',RUSTCACHE_PAGE_CACHE_MB='8')
    subprocess.run([str(binary),'--init-v2'],env=env,check=True,capture_output=True,timeout=60)

def start(path,mode,quota=16,extra=None):
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    env={**os.environ,'RUSTCACHE_ADDR':f'127.0.0.1:{port}','RUSTCACHE_DB':str(path),'RUSTCACHE_MODE':mode,'RUSTCACHE_PASSWORD':'test-only','RUSTCACHE_HOT_CACHE_MB':'1','RUSTCACHE_PAGE_CACHE_MB':'8','RUSTCACHE_LOGICAL_QUOTA_MB':str(quota),'RUSTCACHE_CLEANUP_MS':'50'}
    for k,v in (extra or {}).items():
        if v is None:env.pop(k,None)
        else:env[k]=v
    p=subprocess.Popen([str(BIN)],env=env)
    for _ in range(100):
        if p.poll() is not None:raise RuntimeError(f'server exited {p.returncode}')
        try:
            with Client(port) as c: pass
            return p,port
        except OSError:time.sleep(.05)
    p.kill();p.wait();raise RuntimeError('server startup timeout')


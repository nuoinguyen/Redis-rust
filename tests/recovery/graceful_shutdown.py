"""Real-process SIGTERM regression, not an internal commit fault injection."""
import argparse,contextlib,hashlib,json,os,pathlib,signal,socket,subprocess,sys,tempfile,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import Client

def free_ports():
    with socket.socket() as a,socket.socket() as b:
        a.bind(('127.0.0.1',0));b.bind(('127.0.0.1',0))
        return a.getsockname()[1],b.getsockname()[1]

def env_for(path,fmt,group):
    port,metrics=free_ports()
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    env.update(RUSTCACHE_DB=str(path),RUSTCACHE_STORAGE_FORMAT=fmt,
        RUSTCACHE_ADDR=f'127.0.0.1:{port}',RUSTCACHE_METRICS_ADDR=f'127.0.0.1:{metrics}',
        RUSTCACHE_PASSWORD='test-only',RUSTCACHE_MODE='hybrid',RUSTCACHE_PAGE_CACHE_MB='8',
        RUSTCACHE_HOT_CACHE_MB='1',RUSTCACHE_LOGICAL_QUOTA_MB='32',
        RUSTCACHE_GROUP_COMMIT_US=str(group),RUSTCACHE_GROUP_COMMIT_MODE='fixed',
        RUSTCACHE_MAX_CONNECTIONS='24',RUSTCACHE_MAX_WORK='8',RUSTCACHE_CLEANUP_MS='60000')
    return env,port,metrics

def connect(port):
    c=Client(port)
    try:
        assert c.cmd('AUTH','test-only',typed=True)==('simple',b'OK')
        return c
    except BaseException:
        c.close();raise

def launch(binary,env,port,log):
    p=subprocess.Popen([str(binary)],env=env,stdout=log,stderr=log)
    try:
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            assert p.poll() is None,('startup exit',p.returncode)
            try:
                with connect(port) as c:
                    assert c.cmd('PING',typed=True)==('simple',b'PONG')
                return p
            except OSError:time.sleep(.05)
        raise TimeoutError('startup')
    except BaseException:
        if p.poll() is None:p.kill();p.wait(timeout=10)
        raise

def stop(p):
    if p.poll() is None:p.kill();p.wait(timeout=10)

def scrape(port):
    with socket.create_connection(('127.0.0.1',port),timeout=3) as s:
        s.sendall(b'GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n')
        with s.makefile('rb') as f:
            header,body=f.read().split(b'\r\n\r\n',1)
    if not header.startswith(b'HTTP/1.1 200 '):return None
    rows={}
    for line in body.splitlines():
        if line.startswith(b'#'):continue
        k,v=line.split();rows[k.decode()]=int(v)
    return rows

def wait_for_partial(metrics,p):
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        assert p.poll() is None
        sample=scrape(metrics)
        if sample and sample['rustcache_active_request_slots']==1:return
        time.sleep(.02)
    raise TimeoutError('partial frame was not observed holding a request lease')

def closed_without_response(c):
    # Shutdown may close a socket with unread bytes, causing TCP reset.
    try:
        assert c.f.read(1)==b'', 'unexpected reply on idle/partial socket'
    except ConnectionResetError:pass

def read_outcome(c):
    try:line=c.f.readline()
    except ConnectionResetError:return 'unobserved'
    if not line:return 'unobserved'
    if line==b'+OK\r\n':return 'acknowledged'
    # A truncated response does not count as a successful acknowledgement.
    if not line.endswith(b'\r\n'):return 'unobserved'
    raise AssertionError(('unexpected complete reply',line))

def check(binary,env,entries):
    r=subprocess.run([str(binary),'--check'],env=env,check=True,capture_output=True,text=True,timeout=60)
    tokens=dict(x.split('=',1) for x in r.stdout.split() if '=' in x)
    assert tokens['integrity']=='ok' and int(tokens['entries'])==entries and int(tokens['ttl_entries'])==1,r.stdout
    return r.stdout.strip()

def trial(binary,root,fmt,group):
    path=root/f'{fmt}-{group}.redb';env,port,metrics=env_for(path,fmt,group)
    if fmt=='v2':subprocess.run([str(binary),'--init-v2'],env=env,check=True,capture_output=True,timeout=60)
    payloads={f'pending:{i}':hashlib.shake_256(str(i).encode()).digest(128*1024) for i in range(8)}
    with tempfile.TemporaryFile() as log:
        p=launch(binary,env,port,log)
        try:
            with contextlib.ExitStack() as stack:
                seed=stack.enter_context(connect(port))
                assert seed.cmd('SET','anchor',b'binary\x00anchor','EX',600)==b'OK'
                assert seed.cmd('SET','ack','durable')==b'OK'
                partial=stack.enter_context(connect(port))
                idle=stack.enter_context(connect(port))
                clients={k:stack.enter_context(connect(port)) for k in payloads}
                # All AUTH replies have drained before observing a partial frame.
                partial.s.sendall(Client.frame('SET','partial','never')[:-2])
                wait_for_partial(metrics,p)
                for k,c in clients.items():c.s.sendall(Client.frame('SET',k,payloads[k]))
                # No timing assumption about which complete writes were admitted.
                start=time.monotonic()
                p.send_signal(signal.SIGTERM)
                assert p.wait(timeout=30)==0,('shutdown exit',p.returncode)
                elapsed=time.monotonic()-start
                closed_without_response(partial);closed_without_response(idle)
                outcomes={k:read_outcome(c) for k,c in clients.items()}
        except BaseException:
            log.seek(0);print(log.read().decode(errors='replace'),file=sys.stderr);raise
        finally:stop(p)
        p=launch(binary,env,port,log)
        try:
            with connect(port) as c:
                assert c.cmd('GET','anchor')==b'binary\x00anchor'
                assert 0<c.cmd('TTL','anchor')<=600
                assert c.cmd('GET','ack')==b'durable'
                assert c.cmd('GET','partial') is None
                recovered={}
                for k,value in payloads.items():
                    actual=c.cmd('GET',k)
                    assert actual is None or actual==value,('torn value',k)
                    if outcomes[k]=='acknowledged':assert actual==value,('lost acknowledged write',k)
                    recovered[k]=actual is not None
                assert c.cmd('SET','recovered','yes')==b'OK'
                assert c.cmd('GET','recovered')==b'yes'
            p.terminate();assert p.wait(timeout=30)==0
        finally:stop(p)
    integrity=check(binary,env,3+sum(recovered.values()))
    return dict(storage_format=fmt,group_commit_us=group,signal='SIGTERM',exit_code=0,
        shutdown_seconds=elapsed,partial_lease_observed=True,partial_not_executed=True,idle_closed=True,
        acknowledged_anchor_verified=True,ttl_verified=True,recovery_write_verified=True,
        pending_writes=[dict(key=k,reply=outcomes[k],persisted=recovered[k]) for k in payloads],
        integrity=integrity)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=pathlib.Path,required=True)
    p.add_argument('--storage-format',choices=('v1','v2'),required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args();binary=a.binary.resolve()
    report=dict(sha=os.getenv('GITHUB_SHA','local'),storage_format=a.storage_format,
        scope='development process SIGTERM; timing of admission/commit unspecified',
        complete=False,release_authorized=False,cases=[])
    try:
        with binary.open('rb') as f:report['binary_sha256']=hashlib.file_digest(f,'sha256').hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            for group in (0,10000):
                report['cases'].append(trial(binary,pathlib.Path(tmp),a.storage_format,group))
        report['complete']=True
    except BaseException as e:
        report['error']=repr(e);raise
    finally:
        a.output.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
        print(json.dumps(report,indent=2,allow_nan=False))
if __name__=='__main__':main()

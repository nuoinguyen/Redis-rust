from support import *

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
            assert c.cmd('SET','persistent','old','EX',60)==b'OK'
            assert c.cmd('SET','persistent','new')==b'OK'
            assert c.cmd('TTL','persistent')==-1
            def wait_state(expected):
                for _ in range(100):
                    if b'memory_pressure_blocked:'+str(expected).encode() in c.cmd('INFO'):return
                    time.sleep(.05)
                raise AssertionError('pressure state did not change')
            sample.write_text(str(5*1024*1024));wait_state(1)
            assert c.cmd('SET','blocked','no')[0]=='error'
            assert c.cmd('GET','victim')[0]=='error'
            for _ in range(100):
                info=dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
                if int(info[b'l1_pressure_sweeps'])>0 and int(info[b'l1_entries'])==0:break
                time.sleep(.05)
            else:raise AssertionError('L1 did not drain under pressure')
            assert c.cmd('PING')==b'PONG'
            assert c.cmd('DEL','victim')==1
            sample.write_text(str(3*1024*1024));time.sleep(.5);wait_state(1)
            sample.write_text(str(2*1024*1024));wait_state(0)
            assert c.cmd('GET','blocked') is None
            assert c.cmd('GET','persistent')==b'new'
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


def active_request_budget_test(path):
    p,port=start(path,'disk',16,{
        'RUSTCACHE_MAX_CONNECTIONS':'8','RUSTCACHE_ACTIVE_REQUEST_BUDGET_MB':'32',
        'RUSTCACHE_MEMORY_BUDGET_MB':'128','RUSTCACHE_FRAME_TIMEOUT_MS':'1000'})
    try:
        # Idle sockets must not reserve active frame slots. A partial frame
        # should occupy the only slot, then release it on absolute timeout.
        with Client(port) as idle,Client(port) as first:
            assert first.cmd('AUTH','test-only')==b'OK'
            first.s.sendall(b'*2\r\n$4\r\nECHO\r\n$1000000\r\na')
            time.sleep(.15)
            with Client(port) as denied:
                r=denied.cmd('AUTH','test-only')
                assert r[0]=='error' and b'active request memory budget' in r[1],r
                try:assert denied.s.recv(1)==b''
                except ConnectionResetError:pass
            time.sleep(1.1)
            try:assert first.s.recv(1)==b''
            except ConnectionResetError:pass
            assert idle.cmd('AUTH','test-only')==b'OK'
            assert idle.cmd('PING')==b'PONG'
            info=dict(line.split(b':',1) for line in idle.cmd('INFO').splitlines() if b':' in line)
            assert int(info[b'request_slot_limit'])==1
            assert int(info[b'active_request_slots'])==1
            assert int(info[b'active_request_peak'])==1
            assert int(info[b'request_admission_rejections'])>=1
            assert int(info[b'planned_memory_mb'])==112
            assert int(info[b'memory_budget_mb'])==128
            # One permit covers a pipelined receive allocation until drained.
            idle.s.sendall(idle.frame('ECHO',b'x'*65536)+idle.frame('PING'))
            assert idle.read()==b'x'*65536
            assert idle.read()==b'PONG'
    finally:p.kill();p.wait()
    print('active request memory admission, timeout and pipeline: PASS')

def authentication_config_test(root):
    secret=root/'secret'
    secret.write_bytes(b'test-only\r\n')
    p,port=start(root/'auth-file.redb','disk',16,{
        'RUSTCACHE_PASSWORD':None,'RUSTCACHE_PASSWORD_FILE':str(secret),'RUSTCACHE_AUTH_MAX_FAILURES':'3'})
    try:
        with Client(port) as c:
            assert c.cmd('GET','hidden')[0]=='error'
            assert c.cmd('AUTH','bad')[0]=='error'
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','hidden','ok')==b'OK'
            assert c.cmd('AUTH','bad')[0]=='error'
            assert c.cmd('GET','hidden')[0]=='error'
            assert c.cmd('AUTH','bad')[0]=='error'
            assert c.cmd('AUTH','bad')[0]=='error'
            try:assert c.s.recv(1)==b''
            except ConnectionResetError:pass
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('GET','hidden')==b'ok'
            info=dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
            assert int(info[b'auth_failures'])==4
            assert int(info[b'auth_limit_disconnects'])==1
            assert b'test-only' not in c.cmd('INFO')
    finally:p.kill();p.wait()
    # Bad configuration must fail before database creation. Sanitize inherited
    # RustCache settings to make tests independent of the invoking shell.
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    cases=[({'RUSTCACHE_PASSWORD':'direct','RUSTCACHE_PASSWORD_FILE':str(secret)},b'configure only one'),
           ({'RUSTCACHE_PASSWORD_FILE':str(root/'missing-secret')},b'cannot open password file'),
           ({'RUSTCACHE_PASSWORD_FILE':str(root)},b'password file must be regular'),
           ({'RUSTCACHE_AUTH_MAX_FAILURES':'101'},b'invalid authentication failure limit'),
           ({'RUSTCACHE_MEMORY_HIGH_MB':'1'},b'pressure thresholds require'),
           ({'RUSTCACHE_ADDR':'0.0.0.0:6380'},b'password required')]
    empty=root/'empty-secret';empty.write_bytes(b'\n')
    oversized=root/'oversized-secret';oversized.write_bytes(b'x'*4097)
    cases.extend([({'RUSTCACHE_PASSWORD_FILE':str(empty)},b'invalid password file length'),
                  ({'RUSTCACHE_PASSWORD_FILE':str(oversized)},b'invalid password file length')])
    if os.name=='posix':
        fifo=root/'fifo-secret';os.mkfifo(fifo)
        cases.append(({'RUSTCACHE_PASSWORD_FILE':str(fifo)},b'password file must be regular'))
        cases.extend([({'RUSTCACHE_MODE':os.fsdecode(b'\xff')},b'invalid UTF-8 in RUSTCACHE_MODE'),
                      ({'RUSTCACHE_PASSWORD':os.fsdecode(b'\xff')},b'invalid UTF-8 in RUSTCACHE_PASSWORD')])
    for i,(settings,error) in enumerate(cases):
        path=root/f'invalid-config-{i}.redb'
        result=subprocess.run([str(BIN)],env={**env,'RUSTCACHE_DB':str(path),**settings},
                              capture_output=True,timeout=10)
        assert result.returncode!=0 and error in result.stderr,result.stderr
        assert not path.exists(),path
    print('authentication secret file, attempt limit and fail-closed config: PASS')


def connection_admission_test(path):
    # Observe connection counters through the independent loopback listener,
    # without consuming a Redis connection while measuring saturation.
    import contextlib
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));metrics_port=s.getsockname()[1]
    p,port=start(path,'disk',16,{
        'RUSTCACHE_MAX_CONNECTIONS':'3','RUSTCACHE_METRICS_ADDR':f'127.0.0.1:{metrics_port}',
        'RUSTCACHE_MAX_WORK':'4','RUSTCACHE_GROUP_COMMIT_US':'0'})
    def metrics():
        with socket.create_connection(('127.0.0.1',metrics_port),timeout=3) as s:
            s.sendall(b'GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n')
            with s.makefile('rb') as f:raw=f.read()
        header,body=raw.split(b'\r\n\r\n',1)
        assert header.startswith(b'HTTP/1.1 200 '),header
        return {k.decode():int(v) for k,v in (line.split() for line in body.splitlines() if not line.startswith(b'#'))}
    def wait_count(n):
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            sample=metrics()
            if sample['rustcache_active_connections']==n:return sample
            time.sleep(.02)
        raise AssertionError(('connection count',n,sample))
    try:
        before=wait_count(0)
        with contextlib.ExitStack() as stack:
            clients=[]
            for _ in range(3):
                c=stack.enter_context(Client(port))
                assert c.cmd('AUTH','test-only')==b'OK'
                clients.append(c)
            full=wait_count(3)
            assert full['rustcache_connection_limit']==3 and full['rustcache_connection_peak']==3
            # No request parsing or new task should be needed to reject an
            # over-limit socket; existing admitted clients remain usable.
            for _ in range(8):
                with socket.create_connection(('127.0.0.1',port),timeout=3) as denied:
                    try:assert denied.recv(1)==b''
                    except ConnectionResetError:pass
            assert clients[0].cmd('PING')==b'PONG'
            sample=wait_count(3)
            assert sample['rustcache_connection_admission_rejections_total']-before['rustcache_connection_admission_rejections_total']==8
        wait_count(0)
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('SET','after','recovered')==b'OK'
            assert c.cmd('GET','after')==b'recovered'
        wait_count(0)
        p.terminate();assert p.wait(timeout=15)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    print('connection saturation, accounting and admission recovery: PASS')

from support import *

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
    stats=subprocess.run([str(BIN),'--storage-stats'],env=env,check=True,capture_output=True,timeout=60)
    assert b'storage_phase=inspect' in stats.stdout and b'fragmented_bytes=' in stats.stdout,stats.stdout
    for flag in ('--check','--compact','--check'):
        result=subprocess.run([str(BIN),flag],env=env,check=True,capture_output=True,timeout=60)
        assert b'integrity=ok' in result.stdout and b'entries=2' in result.stdout and b'ttl_entries=1' in result.stdout,result.stdout
        if flag=='--compact':
            assert b'storage_phase=before' in result.stdout and b'storage_phase=after' in result.stdout,result.stdout
    p,port=start(path,'disk')
    try:
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('GET','keep')==b'binary\x00value'
            assert 0<c.cmd('TTL','keep')<=600
            assert c.cmd('GET','plain')==b'v'
    finally:p.kill();p.wait()
    print('offline integrity and compaction: PASS')


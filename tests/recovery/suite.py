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
        active=subprocess.run([str(BIN),'--check'],env={**os.environ,'RUSTCACHE_DB':str(path),'RUSTCACHE_PAGE_CACHE_MB':'8'},
                              capture_output=True,timeout=15)
        assert active.returncode!=0 and b'integrity=ok' not in active.stdout
        p.terminate();assert p.wait(timeout=15)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    env={**os.environ,'RUSTCACHE_DB':str(path),'RUSTCACHE_PAGE_CACHE_MB':'8'}
    invalid=subprocess.run([str(BIN),'--check'],env={**env,'RUSTCACHE_PAGE_CACHE_MB':'0'},capture_output=True,timeout=15)
    assert invalid.returncode!=0 and b'invalid page cache size' in invalid.stderr
    missing=path.with_name('missing-maintenance.redb')
    result=subprocess.run([str(BIN),'--storage-stats'],env={**env,'RUSTCACHE_DB':str(missing)},capture_output=True,timeout=15)
    assert result.returncode!=0 and not missing.exists()
    stats=subprocess.run([str(BIN),'--storage-stats'],env=env,check=True,capture_output=True,timeout=60)
    assert b'maintenance_page_cache_configured_bytes=8388608' in stats.stdout
    assert b'storage_phase=inspect' in stats.stdout and b'fragmented_bytes=' in stats.stdout,stats.stdout
    for flag in ('--check','--compact','--check'):
        result=subprocess.run([str(BIN),flag],env=env,check=True,capture_output=True,timeout=60)
        assert b'maintenance_page_cache_configured_bytes=8388608' in result.stdout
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


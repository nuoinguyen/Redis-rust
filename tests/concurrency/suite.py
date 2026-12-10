from support import *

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


def group_commit_test(path,mode='fixed'):
    opts={'RUSTCACHE_GROUP_COMMIT_US':'5000','RUSTCACHE_GROUP_COMMIT_MODE':mode}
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
            assert int(info[b'group_dispatch_requests'])==96
            assert int(info[b'group_admission_rejections'])==0
            assert 0<int(info[b'group_dispatched'])<=96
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
    print(f'group commit {mode} concurrency and restart: PASS')


def conditional_write_race_test(path):
    p,port=start(path,'hybrid',16,{'RUSTCACHE_L1_WRITE_POLICY':'read-fill','RUSTCACHE_GROUP_COMMIT_US':'1000','RUSTCACHE_GROUP_COMMIT_MODE':'adaptive'})
    try:
        import threading
        for round_id in range(8):
            barrier=threading.Barrier(8,timeout=15)
            key=f'race:{round_id}'
            def writer(i):
                with Client(port) as c:
                    assert c.cmd('AUTH','test-only')==b'OK'
                    barrier.wait()
                    return i,c.cmd('SET',key,str(i),'NX','EX',600)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results=list(pool.map(writer,range(8)))
            winners=[i for i,r in results if r==b'OK']
            assert len(winners)==1 and all(r in (None,b'OK') for _,r in results),results
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                assert c.cmd('GET',key)==str(winners[0]).encode()
                assert 0<c.cmd('TTL',key)<=600
    finally:p.kill();p.wait()
    print('concurrent metadata NX single winner: PASS')

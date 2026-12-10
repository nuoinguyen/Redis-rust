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

"""Real server SIGKILL after sending a complete MSET but before reading reply.

The server may or may not have committed; only old/old or new/new is valid.
This is a timing experiment, not proof of interruption inside redb's commit.
All data lives in temporary files, no production endpoint.
"""
import hashlib,json,os,pathlib,signal,subprocess,tempfile,time
from support import BIN,Client,start,init_v2
ROOT=pathlib.Path(__file__).resolve().parents[2]
QUOTA=32
FMT=os.getenv('RUSTCACHE_TEST_FORMAT','v1')
def payload(label,size):
    seed=hashlib.sha256(label.encode()).digest()
    return (seed*((size+31)//32))[:size]
def connect(port):
    c=Client(port);c.s.settimeout(15)
    if c.cmd('AUTH','test-only')!=b'OK':
        c.close();raise RuntimeError('authentication failed')
    return c
def offline_check(path):
    r=subprocess.run([str(BIN),'--check'],env={**os.environ,'RUSTCACHE_DB':str(path),'RUSTCACHE_STORAGE_FORMAT':FMT},
                     check=True,capture_output=True,text=True,timeout=60)
    assert 'integrity=ok' in r.stdout,r.stdout
    return r.stdout.strip()
def trial(path,size,delay):
    old_a=payload('old-a',size);old_b=payload('old-b',size)
    new_a=payload('new-a',size);new_b=payload('new-b',size)
    if FMT=='v2':init_v2(path)
    opts={'RUSTCACHE_STORAGE_FORMAT':FMT,'RUSTCACHE_GROUP_COMMIT_US':'0','RUSTCACHE_DISK_EVICTION':'noeviction',
          'RUSTCACHE_CLEANUP_MS':'60000'}
    p,port=start(path,'hybrid',QUOTA,opts)
    try:
        with connect(port) as c:
            assert c.cmd('SET','anchor','acknowledged')==b'OK'
            assert c.cmd('SET','a',old_a,'EX',600)==b'OK'
            assert c.cmd('SET','b',old_b,'EX',600)==b'OK'
            assert c.cmd('MGET','a','b')==[old_a,old_b]
            frame=c.frame('MSET','a',new_a,'b',new_b)
            # No read of this response, even if it has reached the kernel.
            c.s.sendall(frame)
            if delay:time.sleep(delay)
            p.kill()
            assert p.wait(timeout=30)==-signal.SIGKILL
    finally:
        if p.poll() is None:p.kill();p.wait()
    integrity=offline_check(path)
    p,port=start(path,'hybrid',QUOTA,opts)
    try:
        with connect(port) as c:
            assert c.cmd('GET','anchor')==b'acknowledged'
            actual=c.cmd('MGET','a','b')
            ttl=[c.cmd('TTL','a'),c.cmd('TTL','b')]
            if actual==[old_a,old_b]:
                assert all(0<t<=600 for t in ttl),ttl
                outcome='rolled_back_or_not_started'
            elif actual==[new_a,new_b]:
                assert ttl==[-1,-1],ttl
                outcome='committed_without_observed_ack'
            else:
                raise AssertionError('torn MSET or unexpected payload after crash')
            # Check normal writes after recovery; no blind retry of ambiguous MSET.
            assert c.cmd('SET','recovered','yes')==b'OK'
            assert c.cmd('GET','recovered')==b'yes'
        p.terminate();assert p.wait(timeout=30)==0
    finally:
        if p.poll() is None:p.kill();p.wait()
    final_integrity=offline_check(path)
    return {'payload_bytes_per_key':size,'requested_delay_seconds':delay,'signal':9,
            'observed_ack':False,'outcome':outcome,'anchor_verified':True,
            'pair_verified':True,'ttl_verified':True,'recovery_write_verified':True,
            'integrity_after_crash':integrity,'integrity_after_recovery_write':final_integrity}
def main():
    output=ROOT/('v2-ambiguous-ack-results.json' if FMT=='v2' else 'ambiguous-ack-results.json')
    report={'sha':os.getenv('GITHUB_SHA','local'),'storage_format':FMT,'scope':'real server SIGKILL after request send, no response read; internal commit phase unknown','complete':False,'trials':[]}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for i,(size,delay) in enumerate(((256*1024,0),(1024*1024,.001),(2*1024*1024,.005))):
                report['trials'].append(trial(pathlib.Path(tmp)/f'case-{i}.redb',size,delay))
                output.write_text(json.dumps(report,indent=2)+'\n')
        report['complete']=True
        print(json.dumps(report,indent=2))
    except Exception as e:
        report['error']=str(e);raise
    finally:output.write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()

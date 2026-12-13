"""Isolated Docker runtime and persistent-volume regression, not a 20 GiB stress test."""
import argparse, json, subprocess, time
from support import Client
MIB=1024*1024

def docker(*args):
    return subprocess.check_output(['docker',*args],text=True,timeout=90).strip()

def inspect(container):
    return json.loads(docker('inspect',container))[0]

def wait_ready(container):
    for _ in range(100):
        state=inspect(container)
        if not state['State']['Running']:
            raise RuntimeError('container exited: '+docker('logs',container))
        mapping=state['NetworkSettings']['Ports'].get('6380/tcp')
        if mapping:
            port=int(mapping[0]['HostPort'])
            try:
                with Client(port) as c:
                    if c.cmd('AUTH','test-only')==b'OK' and c.cmd('PING')==b'PONG':return port
            except (OSError,AssertionError):pass
        time.sleep(.1)
    raise RuntimeError('container startup timeout')

def run(image):
    cid=docker('run','-d','--memory','256m','--memory-swap','256m','--cpus','2',
        '--pids-limit','128','--cap-drop','ALL','--security-opt','no-new-privileges',
        '-p','127.0.0.1::6380',
        '-e','RUSTCACHE_PASSWORD=test-only','-e','RUSTCACHE_PAGE_CACHE_MB=8',
        '-e','RUSTCACHE_HOT_CACHE_MB=8','-e','RUSTCACHE_MAX_CONNECTIONS=8',
        '-e','RUSTCACHE_CONNECTION_BUDGET_MB=256','-e','RUSTCACHE_MAX_WORK=4',
        '-e','RUSTCACHE_LOGICAL_QUOTA_MB=128','-e','RUSTCACHE_GROUP_COMMIT_US=1000',image)
    try:
        port=wait_ready(cid)
        state=inspect(cid)
        assert state['HostConfig']['Memory']==256*MIB
        assert state['HostConfig']['MemorySwap']==256*MIB
        assert state['Config']['User']=='10001'
        payload=(b'abc\x00'*262144)
        # Unauthenticated data access must fail.
        with Client(port) as c:
            assert c.cmd('GET','secret')[0]=='error'
            assert c.cmd('AUTH','test-only')==b'OK'
            # Fragment a large valid frame, then pipeline two responses.
            wire=c.frame('SET','large',payload)
            for start in range(0,len(wire),4093):c.s.sendall(wire[start:start+4093])
            assert c.read()==b'OK'
            assert c.cmd('SET','binary',b'v\x00x')==b'OK'
            c.s.sendall(c.frame('GET','large')+c.frame('MGET','binary','large','absent'))
            assert c.read()==payload
            assert c.read()==[b'v\x00x',payload,None]
            for i in range(16):assert c.cmd('SET',f'persist:{i}',payload)==b'OK'
        # Capture real cgroup-v2 accounting where available. Docker's configured
        # limit alone is not proof of graceful operation under full pressure.
        try:
            peak=int(docker('exec',cid,'cat','/sys/fs/cgroup/memory.peak'))
            assert 0<peak<=256*MIB
            print(f'cgroup_memory_peak_bytes={peak}')
        except subprocess.CalledProcessError:
            print('cgroup v2 memory.peak unavailable; not measured')
        docker('stop','--time','30',cid)
        state=inspect(cid)['State']
        assert state['ExitCode']==0 and not state['OOMKilled'],state
        docker('start',cid)
        port=wait_ready(cid)
        with Client(port) as c:
            assert c.cmd('AUTH','test-only')==b'OK'
            assert c.cmd('GET','large')==payload
            for i in range(16):assert c.cmd('GET',f'persist:{i}')==payload
        docker('stop','--time','30',cid)
        state=inspect(cid)['State']
        assert state['ExitCode']==0 and not state['OOMKilled'],state
        print('container runtime, bounded configuration, segmented replies and restart: PASS')
    finally:
        subprocess.run(['docker','rm','-f','-v',cid],check=True,timeout=90)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--image',default='rustcache:ci')
    run(p.parse_args().image)

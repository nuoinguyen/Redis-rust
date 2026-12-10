"""Isolated cgroup-v2 dataset > memory acceptance test; Docker required.

Uses a disposable container and anonymous volume, verifies every acknowledged
record after restart. No production endpoints or host bind mounts.
"""
import argparse, concurrent.futures, hashlib, json, os, pathlib, subprocess, time
from support import Client
from integration.container_runtime import docker, inspect, wait_ready
MIB=1024*1024
ROOT=pathlib.Path(__file__).resolve().parents[2]

def payload(i):
    # Deterministic per-key binary data. No huge client-side dataset allocation.
    return hashlib.sha256(i.to_bytes(8,'big')).digest()*(MIB//32)

def accounting(cid):
    def read(name):return docker('exec',cid,'cat','/sys/fs/cgroup/'+name)
    return {'peak_bytes':int(read('memory.peak')),
            'current_bytes':int(read('memory.current')),
            'limit_bytes':int(read('memory.max')),
            'events':{k:int(v) for k,v in (line.split() for line in read('memory.events').splitlines())}}

def check_accounting(data,limit):
    assert data['limit_bytes']==limit and 0<data['peak_bytes']<=limit,data
    assert data['events'].get('oom',0)==0 and data['events'].get('oom_kill',0)==0,data

def run(args):
    dataset=args.dataset_mib;memory=args.memory_mib
    if not 128<=memory<=4096 or not memory<dataset<=32768:
        raise ValueError('requires 128–4096 MiB memory and a larger dataset, max 32768 MiB')
    if not 1<=args.clients<=8:raise ValueError('clients must be 1–8')
    cid=docker('run','-d','--memory',f'{memory}m','--memory-swap',f'{memory}m','--cpus','2',
        '--pids-limit','128','--cap-drop','ALL','--security-opt','no-new-privileges',
        '-p','127.0.0.1::6380','-e','RUSTCACHE_PASSWORD=test-only',
        '-e','RUSTCACHE_PAGE_CACHE_MB=8','-e','RUSTCACHE_HOT_CACHE_MB=16',
        '-e','RUSTCACHE_MAX_CONNECTIONS=16','-e','RUSTCACHE_CONNECTION_BUDGET_MB=512',
        '-e','RUSTCACHE_MAX_WORK=16','-e',f'RUSTCACHE_LOGICAL_QUOTA_MB={dataset+64}',
        '-e','RUSTCACHE_DISK_EVICTION=noeviction','-e','RUSTCACHE_GROUP_COMMIT_US=0',
        '-e','RUSTCACHE_CLEANUP_MS=60000',args.image)
    report={'scope':'dataset exceeds configured cgroup memory; not NVMe performance acceptance',
            'sha':os.getenv('GITHUB_SHA','local'),'dataset_mib':dataset,'memory_mib':memory,
            'clients':args.clients,'complete':False}
    def save():
        args.output.write_text(json.dumps(report,indent=2)+'\n')
    def connect(port):
        c=Client(port);c.s.settimeout(30)
        if c.cmd('AUTH','test-only')!=b'OK':c.close();raise RuntimeError('authentication failed')
        return c
    def stop():
        docker('stop','--time','30',cid)
        state=inspect(cid)['State']
        assert state['ExitCode']==0 and not state['OOMKilled'],state
    try:
        port=wait_ready(cid)
        host=inspect(cid)['HostConfig']
        assert host['Memory']==memory*MIB and host['MemorySwap']==memory*MIB
        # Refuse unsafe low disk headroom; no writes outside disposable volume.
        free_kib=int(docker('exec',cid,'df','-Pk','/data').splitlines()[-1].split()[3])
        if free_kib*1024<(dataset*3+256)*MIB:
            raise RuntimeError('insufficient isolated volume free space for database and recovery')
        initial=accounting(cid);check_accounting(initial,memory*MIB)
        start=time.monotonic()
        with connect(port) as c:
            for i in range(dataset):
                reply=c.cmd('SET',f'data:{i}',payload(i))
                assert reply==b'OK',(i,reply)
            info=dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
            assert int(info[b'logical_bytes'])>dataset*MIB
            report['logical_bytes']=int(info[b'logical_bytes'])
            report['physical_file_bytes']=int(info[b'physical_file_bytes'])
        report['write_seconds']=time.monotonic()-start
        report['acknowledged_records']=dataset
        report['before_restart']=accounting(cid);check_accounting(report['before_restart'],memory*MIB);save()
        stop()
        docker('start',cid);port=wait_ready(cid)
        start=time.monotonic()
        def verify(worker):
            checked=0
            with connect(port) as c:
                for i in range(worker,dataset,args.clients):
                    assert c.cmd('GET',f'data:{i}')==payload(i),f'wrong or missing key {i}'
                    checked+=1
            return checked
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.clients) as pool:
            report['verified_records']=sum(pool.map(verify,range(args.clients)))
        assert report['verified_records']==dataset
        report['verify_seconds']=time.monotonic()-start
        report['after_restart']=accounting(cid);check_accounting(report['after_restart'],memory*MIB)
        stop();report['complete']=True;save()
        print(json.dumps(report,indent=2))
    finally:
        subprocess.run(['docker','rm','-f','-v',cid],check=True,timeout=90)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image',default='rustcache:ci')
    p.add_argument('--dataset-mib',type=int,default=320)
    p.add_argument('--memory-mib',type=int,default=256)
    p.add_argument('--clients',type=int,default=4)
    p.add_argument('--output',type=pathlib.Path,default=ROOT/'dataset-stress-results.json')
    run(p.parse_args())

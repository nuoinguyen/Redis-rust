"""Small reproducible comparative baseline; not a hardware/NVMe acceptance run.
Start isolated engines sequentially on the same temporary filesystem.
Redis AOF always vs default redb durable transaction; not identical failure models.
"""
import json, os, pathlib, platform, shutil, socket, subprocess, sys, tempfile, time
from support import Client, start
ROOT=pathlib.Path(__file__).resolve().parents[2]
BENCH=ROOT/'tests'/'benchmark.py'

def redis(root):
    binary=shutil.which('redis-server')
    if not binary:raise RuntimeError('redis-server missing')
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    p=subprocess.Popen([binary,'--bind','127.0.0.1','--port',str(port),'--save','',
        '--appendonly','yes','--appendfsync','always','--auto-aof-rewrite-percentage','0',
        '--dir',str(root),'--requirepass','test-only'],stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if p.poll() is not None:raise RuntimeError('redis exited')
            try:
                with Client(port) as c:
                    if c.cmd('AUTH','test-only')==b'OK':return p,port
            except (OSError,AssertionError):pass
            time.sleep(.05)
        raise RuntimeError('redis startup timeout')
    except BaseException:
        if p.poll() is None:p.kill()
        p.wait();raise

def stop(p):
    if p.poll() is None:p.terminate()
    try:p.wait(timeout=30)
    except subprocess.TimeoutExpired:p.kill();p.wait();raise
    if p.returncode!=0:raise RuntimeError(f'server shutdown failed: {p.returncode}')

def info(port):
    with Client(port) as c:
        assert c.cmd('AUTH','test-only')==b'OK'
        return dict(line.split(':',1) for line in c.cmd('INFO').decode().splitlines() if ':' in line)

def main():
    out=ROOT/'benchmark-results.json'
    report={'scope':'CI small uniform workload; not NVMe or 20 GiB acceptance',
        'host':{'platform':platform.platform(),'cpu_count':os.cpu_count(),
                'redis':subprocess.check_output(['redis-server','--version'],text=True).strip()},
        'git_sha':os.getenv('GITHUB_SHA','local'),'results':[]}
    with tempfile.TemporaryDirectory() as tmp:
        root=pathlib.Path(tmp)
        report['host']['filesystem']=subprocess.check_output(['stat','-f','-c','%T',str(root)],text=True).strip()
        for name,mode,group,collection in [('redis-aof-always',None,0,'fixed'),('rustcache-disk','disk',0,'fixed'),
                                ('rustcache-hybrid','hybrid',0,'fixed'),('rustcache-group','hybrid',1000,'fixed'),
                                ('rustcache-adaptive','hybrid',1000,'adaptive')]:
            folder=root/name;folder.mkdir()
            p,port=redis(folder) if mode is None else start(folder/'cache.redb',mode,128,{
                'RUSTCACHE_GROUP_COMMIT_US':str(group),'RUSTCACHE_GROUP_COMMIT_MODE':collection,'RUSTCACHE_DISK_EVICTION':'noeviction',
                'RUSTCACHE_CLEANUP_MS':'60000','RUSTCACHE_MAX_WORK':'32'})
            try:
                for ratio in (.95,.50):
                    before=info(port)
                    result=json.loads(subprocess.check_output([sys.executable,str(BENCH),'--port',str(port),
                        '--clients','8','--keys','256','--operations','4000','--value-bytes','1024',
                        '--read-ratio',str(ratio)],env={**os.environ,'RUSTCACHE_PASSWORD':'test-only'},text=True,timeout=120))
                    assert result['errors']==0 and result['read_misses']==0,result
                    after=info(port)
                    if mode is not None:
                        result['telemetry_delta']={k:int(after[k])-int(before[k]) for k in
                            ('writer_acquires','writer_wait_ns','commit_attempts','commit_ns','group_commits','group_writes','group_dispatched','group_dispatch_requests','group_singletons','group_queue_wait_ns','group_admission_rejections')}
                    report['results'].append({'engine':name,'durability':'AOF fsync always' if mode is None else 'redb default durable commits',
                                              'group_us':group,'collection':collection,**result})
                    # Save partial results for debugging; never count a partial file as a pass.
                    out.write_text(json.dumps(report,indent=2)+'\n')
            finally:stop(p)
    report['complete']=True
    out.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()

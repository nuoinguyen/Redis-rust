"""Observe host free space during local workloads and interrupt on a breach.

Polling is not a reservation. A hard kill or a Docker command interrupted
before the frozen runner's finally block may leave resources. The caller
must independently check its Docker inventory; never prune unknown objects.
"""
import math,os,pathlib,shutil,signal,subprocess,time
from runtime_prune_full_scale import require

def observe(path,device,reserve):
    require(path.stat().st_dev==device,'host backing filesystem changed')
    free=shutil.disk_usage(path).free
    require(free>=reserve,'host free space fell below reserved minimum')
    return free

def validate_host_guard(value,reserve_bytes=None):
    """Validate recorded observations, never attest actual disk capacity."""
    require(type(value) is dict and set(value)=={'status','reserve_bytes',
        'minimum_observed_free_bytes','samples','interval_seconds','hardware_attestation'},
        'invalid host guard fields')
    require(value['status']=='OBSERVED_ABOVE_RESERVE' and
        value['hardware_attestation']=='NOT_VERIFIED','invalid host guard status')
    reserve=value['reserve_bytes'];minimum=value['minimum_observed_free_bytes']
    require(type(reserve) is int and 20*1024**3<=reserve<=1024*1024**3,
        'invalid recorded host reserve')
    require(reserve_bytes is None or reserve==reserve_bytes,'host reserve mismatch')
    require(type(minimum) is int and minimum>=reserve,'recorded host reserve breach')
    require(type(value['samples']) is int and value['samples']>=3,'insufficient host guard samples')
    interval=value['interval_seconds']
    require(type(interval) in (int,float) and math.isfinite(interval) and 0<interval<=5,
        'invalid recorded host guard interval')
    return dict(value)

def guarded_run(argv,*,cwd,env,stdout,timeout,host_path,reserve_bytes,
                interval=2,grace=120):
    require(type(reserve_bytes) is int and reserve_bytes>0,'invalid host reserve')
    require(type(timeout) in (int,float) and math.isfinite(timeout) and timeout>0,'invalid timeout')
    require(0<interval<=5 and 0<=grace<=180,'invalid guard timing')
    path=pathlib.Path(host_path).resolve(strict=True)
    device=path.stat().st_dev
    minimum=observe(path,device,reserve_bytes)
    samples=1
    cancelled=[]
    def on_signal(signum,frame):
        if not cancelled:cancelled.append(signum)
    old={}
    p=None
    def check():
        if cancelled:raise InterruptedError('local workload interrupted by signal '+str(cancelled[0]))
    try:
        for sig in (signal.SIGINT,signal.SIGTERM):
            old[sig]=signal.signal(sig,on_signal)
        check()
        # Fresh session prevents terminal Ctrl-C from interrupting the child
        # twice. Send SIGINT to its leader to permit frozen Python finally.
        p=subprocess.Popen(argv,cwd=cwd,env=env,stdout=stdout,stderr=subprocess.STDOUT,
                           start_new_session=True)
        deadline=time.monotonic()+timeout
        while True:
            check()
            minimum=min(minimum,observe(path,device,reserve_bytes));samples+=1
            remaining=deadline-time.monotonic()
            if remaining<=0:raise subprocess.TimeoutExpired(argv,timeout)
            try:
                code=p.wait(timeout=min(interval,remaining))
            except subprocess.TimeoutExpired:continue
            check()
            minimum=min(minimum,observe(path,device,reserve_bytes));samples+=1
            if code:raise subprocess.CalledProcessError(code,argv)
            return dict(status='OBSERVED_ABOVE_RESERVE',reserve_bytes=reserve_bytes,
                        minimum_observed_free_bytes=minimum,samples=samples,
                        interval_seconds=interval,hardware_attestation='NOT_VERIFIED')
    except BaseException:
        if p is not None and p.poll() is None:
            try:p.send_signal(signal.SIGINT)
            except ProcessLookupError:pass
            try:p.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                # Do not signal arbitrary Docker resources. The known
                # process group is best-effort terminated; caller detects leaks.
                try:os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                p.wait(timeout=30)
        raise
    finally:
        for sig,handler in old.items():signal.signal(sig,handler)

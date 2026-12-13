"""Paired measurement of the existing SET/MSET lock-scope fix.
Shared CI diagnostics only, not an NVMe acceptance threshold.
"""
import argparse,concurrent.futures,hashlib,json,math,os,pathlib,platform,statistics,subprocess,sys,tempfile,threading,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import support
from support import Client
BASE="9c3b72140ad890a1b38ee064f5b746589c68bd1d"
FIX="7855c5f856f9f86efbe11ca5686d559c7ca66ab7"
PAYLOAD=2*1024*1024
WRITES=48
READERS=2
REPEATS=3
KEYS=("marker:a","marker:b","data:a","data:b")
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def stop(p):
    if p.poll() is None:p.terminate()
    try:p.wait(timeout=30)
    except BaseException:
        if p.poll() is None:p.kill()
        p.wait();raise
    require(p.returncode==0,"server shutdown failed")
def value(marker,side):
    return hashlib.shake_256(marker+b":"+side).digest(PAYLOAD)
def latency(rows):
    require(bool(rows),"empty latency sample")
    rows=sorted(rows)
    def q(p):return rows[min(len(rows)-1,math.ceil(len(rows)*p)-1)]/1e6
    return {"operations":len(rows),"p50_ms":q(.5),"p95_ms":q(.95),"p99_ms":q(.99)}
def connect(port):
    c=Client(port)
    try:require(c.cmd("AUTH","test-only")==b"OK","AUTH")
    except BaseException:c.close();raise
    return c
def verify(port,marker):
    with connect(port) as c:
        require(c.cmd("MGET",KEYS[0],KEYS[1])==[marker,marker],"marker mismatch")
        for key,side in zip(KEYS[2:],(b"a",b"b")):
            require(c.cmd("GET",key)==value(marker,side),"payload mismatch")
def trial(binary,storage,folder):
    folder.mkdir();db=folder/"data.redb"
    support.BIN=binary
    if storage=="v2":support.init_v2(db,binary)
    extra={"RUSTCACHE_STORAGE_FORMAT":storage,"RUSTCACHE_CONFIG":None,"RUSTCACHE_PASSWORD_FILE":None,
           "RUSTCACHE_GROUP_COMMIT_US":"0","RUSTCACHE_DISK_EVICTION":"noeviction","RUSTCACHE_PHYSICAL_HIGH_WATER_MB":"0",
           "RUSTCACHE_HOT_CACHE_MB":"8","RUSTCACHE_PAGE_CACHE_MB":"8","RUSTCACHE_MAX_WORK":"8",
           "RUSTCACHE_MAX_CONNECTIONS":"8","RUSTCACHE_CONNECTION_BUDGET_MB":"256","RUSTCACHE_CLEANUP_MS":"60000"}
    p,port=support.start(db,"hybrid",64,extra)
    try:
        marker=b"initial"
        with connect(port) as c:
            require(c.cmd("MSET",KEYS[0],marker,KEYS[1],marker,KEYS[2],value(marker,b"a"),KEYS[3],value(marker,b"b"))==b"OK","initial MSET")
        # Precompute payloads off the timed client threads. Bound total
        # client-side data to eight pairs; marker values still vary per write.
        payloads=[(value(str(i).encode(),b"a"),value(str(i).encode(),b"b")) for i in range(8)]
        barrier=threading.Barrier(READERS+1,timeout=15);done=threading.Event()
        def writer():
            rows=[]
            try:
                with connect(port) as c:
                    barrier.wait()
                    start=time.perf_counter_ns()
                    for i in range(WRITES):
                        marker=str(i).encode();a,b=payloads[i%len(payloads)]
                        t=time.perf_counter_ns()
                        require(c.cmd("MSET",KEYS[0],marker,KEYS[1],marker,KEYS[2],a,KEYS[3],b)==b"OK","MSET failed")
                        rows.append(time.perf_counter_ns()-t)
                    return rows,(time.perf_counter_ns()-start)/1e9
            finally:done.set()
        def reader():
            rows=[]
            with connect(port) as c:
                barrier.wait()
                while not done.is_set():
                    t=time.perf_counter_ns();r=c.cmd("MGET",KEYS[0],KEYS[1]);rows.append(time.perf_counter_ns()-t)
                    require(isinstance(r,list) and len(r)==2 and r[0] is not None and r[0]==r[1],"non-atomic MGET snapshot")
            return rows
        with concurrent.futures.ThreadPoolExecutor(max_workers=READERS+1) as pool:
            w=pool.submit(writer);rs=[pool.submit(reader) for _ in range(READERS)]
            writes,seconds=w.result(timeout=120)
            reads=[n for f in rs for n in f.result(timeout=15)]
        final=str(WRITES-1).encode();expected=payloads[(WRITES-1)%len(payloads)]
        def final_check(port):
            with connect(port) as c:
                require(c.cmd("MGET",*KEYS[:2])==[final,final],"final markers")
                for key,val in zip(KEYS[2:],expected):require(c.cmd("GET",key)==val,"final payload")
        final_check(port)
        result={"writes":latency(writes),"reads":latency(reads),"seconds":seconds,
                "write_ops_per_sec":len(writes)/seconds,"read_ops_per_sec":len(reads)/seconds,
                "snapshot_mismatches":0,"errors":0}
    finally:stop(p)
    p,port=support.start(db,"hybrid",64,extra)
    try:final_check(port)
    finally:stop(p)
    result["reopened_final_values_verified"]=4
    return result
def main():
    a=argparse.ArgumentParser()
    for k in ("baseline","candidate","output"):a.add_argument("--"+k,type=pathlib.Path,required=True)
    args=a.parse_args()
    binaries={"baseline":args.baseline.resolve(strict=True),"candidate":args.candidate.resolve(strict=True)}
    report={"scope":"paired shared CI diagnostic; not native hardware acceptance or production performance proof",
            "baseline_sha":BASE,"candidate_sha":FIX,"host":platform.platform(),"cpu_count":os.cpu_count(),
            "payload_bytes_per_mset":PAYLOAD*2,"writes_per_trial":WRITES,"readers":READERS,"repeats":REPEATS,
            "complete":False,"trials":[]}
    def save():
        args.output.write_text(json.dumps(report,indent=2,allow_nan=False)+"\n")
    save()
    with tempfile.TemporaryDirectory(prefix="rc-mset-ab-") as tmp:
        root=pathlib.Path(tmp)
        for storage in ("v1","v2"):
            for i in range(REPEATS):
                # Alternate order to reduce warm-host and filesystem bias.
                order=("baseline","candidate") if i%2==0 else ("candidate","baseline")
                for kind in order:
                    result=trial(binaries[kind],storage,root/f"{storage}-{i}-{kind}")
                    row={"storage":storage,"repeat":i,"variant":kind,**result}
                    report["trials"].append(row);save()
                    print(json.dumps(row,allow_nan=False),flush=True)
    summary={}
    for storage in ("v1","v2"):
        summary[storage]={}
        for kind in binaries:
            rows=[x for x in report["trials"] if x["storage"]==storage and x["variant"]==kind]
            require(len(rows)==REPEATS,"missing trials")
            summary[storage][kind]={"median_write_ops_per_sec":statistics.median(r["write_ops_per_sec"] for r in rows),
                                    "median_read_p99_ms":statistics.median(r["reads"]["p99_ms"] for r in rows),
                                    "median_write_p99_ms":statistics.median(r["writes"]["p99_ms"] for r in rows)}
    report["summary"]=summary;report["complete"]=True;save()
    print(json.dumps(summary,indent=2,allow_nan=False),flush=True)
if __name__=="__main__":main()

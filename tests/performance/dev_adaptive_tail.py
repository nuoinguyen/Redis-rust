"""Redis 8.0 core vs exact RustCache V2 source, durable changed-value workload.
Shared CI only; no native performance acceptance or production recommendation.
"""
import argparse,concurrent.futures,hashlib,json,math,os,pathlib,platform,random,statistics,subprocess,sys,tempfile,threading,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import support
from support import Client
from performance.compare_ci import stop,info
SHA="b6cb0db9db7bf1622a94dfa1a2cd92a033d0b23c"
VERSION="8.0.0"
KEYS=256
OPS=200000
CLIENTS=8
SIZE=1024
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def connect(port):
    c=Client(port)
    try:require(c.cmd("AUTH","test-only")==b"OK","AUTH failed")
    except BaseException:c.close();raise
    return c
def run_workload(port,ratio):
    # Every client owns disjoint keys, so every GET can verify the most
    # recent acknowledged value without cross-client ordering ambiguity.
    payloads=[hashlib.shake_256(str(i).encode()).digest(SIZE) for i in range(64)]
    with connect(port) as c:
        for k in range(KEYS):require(c.cmd("SET",str(k),payloads[0])==b"OK","preload")
    before=info(port)
    barrier=threading.Barrier(CLIENTS,timeout=15)
    def worker(n):
        rng=random.Random(n);state=[0]*(KEYS//CLIENTS);reads=[];writes=[]
        with connect(port) as c:
            barrier.wait();start=time.perf_counter_ns()
            for _ in range(OPS//CLIENTS):
                k=rng.randrange(len(state));key=str(n*len(state)+k)
                read=rng.random()<ratio
                if read:
                    t=time.perf_counter_ns();v=c.cmd("GET",key);reads.append(time.perf_counter_ns()-t)
                    require(v==payloads[state[k]],"read mismatch")
                else:
                    state[k]=(state[k]+1)%len(payloads)
                    t=time.perf_counter_ns();v=c.cmd("SET",key,payloads[state[k]]);writes.append(time.perf_counter_ns()-t)
                    require(v==b"OK","write error")
            return reads,writes,state,start,time.perf_counter_ns()
    with concurrent.futures.ThreadPoolExecutor(max_workers=CLIENTS) as pool:
        rows=list(pool.map(worker,range(CLIENTS)))
    elapsed=(max(r[4] for r in rows)-min(r[3] for r in rows))/1e9
    def stats(items):
        data=sorted(items);require(bool(data),"no latency samples")
        return {"count":len(data),"p50_ms":data[math.ceil(.50*len(data))-1]/1e6,"p99_ms":data[math.ceil(.99*len(data))-1]/1e6,"p999_ms":data[math.ceil(.999*len(data))-1]/1e6}
    expected={str(n*(KEYS//CLIENTS)+k):payloads[v] for n,row in enumerate(rows) for k,v in enumerate(row[2])}
    after=info(port)
    metrics=("writer_acquires","writer_wait_ns","commit_attempts","commit_ns","group_writes","group_commits","group_admission_rejections")
    delta={k:int(after[k])-int(before[k]) for k in metrics if k in before and k in after}
    return {"ops_per_sec":OPS/elapsed,"seconds":elapsed,"reads":stats([v for r in rows for v in r[0]]),"writes":stats([v for r in rows for v in r[1]]),"errors":0,"read_misses":0,"telemetry_delta":delta},expected
def trial(root,binary,ratio):
    root.mkdir()
    db=root/"cache.redb"
    support.BIN=binary
    support.init_v2(db,binary)
    extra={"RUSTCACHE_STORAGE_FORMAT":"v2","RUSTCACHE_CONFIG":None,"RUSTCACHE_PASSWORD_FILE":None,
           "RUSTCACHE_GROUP_COMMIT_US":"1000","RUSTCACHE_GROUP_COMMIT_MODE":"adaptive",
           "RUSTCACHE_HOT_CACHE_MB":"8","RUSTCACHE_PAGE_CACHE_MB":"8","RUSTCACHE_DISK_EVICTION":"noeviction",
           "RUSTCACHE_PHYSICAL_HIGH_WATER_MB":"0","RUSTCACHE_MAX_WORK":"8","RUSTCACHE_CLEANUP_MS":"60000"}
    def launch():return support.start(db,"hybrid",128,extra)
    p,port=launch()
    try:metrics,expected=run_workload(port,ratio)
    finally:stop(p)
    p,port=launch()
    try:
        with connect(port) as c:
            for key,value in expected.items():require(c.cmd("GET",key)==value,"reopened value mismatch")
    finally:stop(p)
    require(metrics["telemetry_delta"]["group_writes"]==metrics["writes"]["count"],"group write count")
    require(metrics["telemetry_delta"]["group_admission_rejections"]==0,"admission rejection")
    metrics["reopened_values_verified"]=len(expected)
    return metrics
def main():
    p=argparse.ArgumentParser()
    for n in ("baseline","candidate","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
    a=p.parse_args()
    bins={"baseline":a.baseline.resolve(strict=True),"candidate":a.candidate.resolve(strict=True)}
    report={"baseline_sha":SHA,"candidate_sha":"7cf821fe542b6025ae6bab15d10bfdda0b179e48","harness_sha":os.environ["GITHUB_SHA"],"binary_sha256":{k:hashlib.sha256(v.read_bytes()).hexdigest() for k,v in bins.items()},
        "scope":"paired longer shared CI inline stage confirmation, 1KiB changed values; not native acceptance","host":platform.platform(),"cpu_count":os.cpu_count(),"complete":False,"trials":[]}
    def save():a.output.write_text(json.dumps(report,indent=2,allow_nan=False)+"\n")
    save()
    with tempfile.TemporaryDirectory(prefix="rc-adaptive-tail-") as tmp:
        root=pathlib.Path(tmp)
        report["filesystem"]=subprocess.check_output(["stat","-f","-c","%T",tmp],text=True).strip()
        for i in range(4):
            for ratio in (.95,.50):
                order=("baseline","candidate") if i%2==0 else ("candidate","baseline")
                for kind in order:
                    row={"repeat":i,"engine":kind,"read_ratio":ratio,**trial(root/f"{i}-{ratio}-{kind}",bins[kind],ratio)}
                    report["trials"].append(row);save();print(json.dumps(row),flush=True)
    report["summary"]={}
    for ratio in (.95,.50):
        report["summary"][str(ratio)]={}
        for kind in bins:
            rows=[r for r in report["trials"] if r["engine"]==kind and r["read_ratio"]==ratio]
            require(len(rows)==4,"incomplete trials")
            report["summary"][str(ratio)][kind]={"median_ops_per_sec":statistics.median(r["ops_per_sec"] for r in rows),"median_write_p99_ms":statistics.median(r["writes"]["p99_ms"] for r in rows),"median_read_p99_ms":statistics.median(r["reads"]["p99_ms"] for r in rows),"median_write_p999_ms":statistics.median(r["writes"]["p999_ms"] for r in rows),"median_commits":statistics.median(r["telemetry_delta"]["group_commits"] for r in rows)}
    report["complete"]=True;save();print(json.dumps(report["summary"],indent=2),flush=True)
if __name__=="__main__":main()

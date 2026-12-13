"""Redis 8.0 core vs exact RustCache V2 source, durable changed-value workload.
Shared CI only; no native performance acceptance or production recommendation.
"""
import argparse,concurrent.futures,hashlib,json,math,os,pathlib,platform,random,statistics,subprocess,sys,tempfile,threading,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import support
from support import Client
from performance.compare_ci import redis,stop,info
SHA="0853765507b2cd520dc06dc6be3326ff514d9f96"
VERSION="8.0.0"
KEYS=256
OPS=4000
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
        return {"count":len(data),"p50_ms":data[math.ceil(.50*len(data))-1]/1e6,"p99_ms":data[math.ceil(.99*len(data))-1]/1e6}
    expected={str(n*(KEYS//CLIENTS)+k):payloads[v] for n,row in enumerate(rows) for k,v in enumerate(row[2])}
    after=info(port)
    metrics=("writer_acquires","writer_wait_ns","commit_attempts","commit_ns","group_writes","group_commits","group_admission_rejections")
    delta={k:int(after[k])-int(before[k]) for k in metrics if k in before and k in after}
    return {"ops_per_sec":OPS/elapsed,"seconds":elapsed,"reads":stats([v for r in rows for v in r[0]]),"writes":stats([v for r in rows for v in r[1]]),"errors":0,"read_misses":0,"telemetry_delta":delta},expected
def trial(root,kind,ratio):
    root.mkdir()
    db=root/"cache.redb"
    group="1000" if kind=="v2-adaptive" else "0"
    extra={"RUSTCACHE_STORAGE_FORMAT":"v2","RUSTCACHE_CONFIG":None,"RUSTCACHE_PASSWORD_FILE":None,
           "RUSTCACHE_GROUP_COMMIT_US":group,"RUSTCACHE_GROUP_COMMIT_MODE":"adaptive",
           "RUSTCACHE_HOT_CACHE_MB":"8","RUSTCACHE_PAGE_CACHE_MB":"8","RUSTCACHE_DISK_EVICTION":"noeviction",
           "RUSTCACHE_PHYSICAL_HIGH_WATER_MB":"0","RUSTCACHE_MAX_WORK":"8","RUSTCACHE_CLEANUP_MS":"60000"}
    if kind!="redis":support.init_v2(db)
    def launch():return redis(root) if kind=="redis" else support.start(db,"hybrid",128,extra)
    p,port=launch()
    try:
        if kind=="redis":require(info(port)["redis_version"]==VERSION,"Redis version mismatch")
        metrics,expected=run_workload(port,ratio)
    finally:stop(p)
    p,port=launch()
    try:
        with connect(port) as c:
            for key,value in expected.items():require(c.cmd("GET",key)==value,"reopened value mismatch")
    finally:stop(p)
    metrics["reopened_values_verified"]=len(expected)
    return metrics
def main():
    p=argparse.ArgumentParser();p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
    require(subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()==SHA,"source SHA")
    import shutil
    redis_bin=pathlib.Path(shutil.which("redis-server")).resolve(strict=True)
    report={"candidate_sha":SHA,"redis_version":VERSION,"redis_binary_sha256":hashlib.sha256(redis_bin.read_bytes()).hexdigest(),
      "rustcache_binary_sha256":hashlib.sha256(support.BIN.read_bytes()).hexdigest(),
      "host":platform.platform(),"cpu_count":os.cpu_count(),"scope":"Redis core-only 8.0.0, AOF always vs redb durable V2 default chunk; distinct failure models; shared CI, not native acceptance",
      "keys":KEYS,"operations_per_trial":OPS,"clients":CLIENTS,"value_bytes":SIZE,"complete":False,"trials":[]}
    def save():a.output.write_text(json.dumps(report,indent=2,allow_nan=False)+"\n")
    save()
    with tempfile.TemporaryDirectory(prefix="rc-redis8-") as tmp:
        root=pathlib.Path(tmp)
        report["filesystem"]=subprocess.check_output(["stat","-f","-c","%T",tmp],text=True).strip()
        kinds=("redis","v2-durable","v2-adaptive")
        for i in range(3):
            for ratio in (.95,.50):
                for kind in kinds[i:]+kinds[:i]:
                    row={"repeat":i,"engine":kind,"read_ratio":ratio,**trial(root/f"{i}-{ratio}-{kind}",kind,ratio)}
                    report["trials"].append(row);save();print(json.dumps(row),flush=True)
    report["summary"]={}
    for ratio in (.95,.50):
        report["summary"][str(ratio)]={}
        for kind in kinds:
            rows=[r for r in report["trials"] if r["engine"]==kind and r["read_ratio"]==ratio]
            require(len(rows)==3,"incomplete trials")
            report["summary"][str(ratio)][kind]={"median_ops_per_sec":statistics.median(r["ops_per_sec"] for r in rows),"median_write_p99_ms":statistics.median(r["writes"]["p99_ms"] for r in rows),"median_read_p99_ms":statistics.median(r["reads"]["p99_ms"] for r in rows)}
    report["complete"]=True;save();print(json.dumps(report["summary"],indent=2),flush=True)
if __name__=="__main__":main()

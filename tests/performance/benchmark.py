"""Opt-in RESP2 latency/throughput benchmark. Run against an isolated test server.

Uses unique keys and removes them after the run. No external packages.
Example: python3 tests/benchmark.py --port 6380 --password-env RUSTCACHE_PASSWORD
"""
import argparse, concurrent.futures, json, os, random, statistics, time, uuid
from support import Client

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--port',type=int,default=6380)
    p.add_argument('--password-env',default='RUSTCACHE_PASSWORD')
    p.add_argument('--clients',type=int,default=8)
    p.add_argument('--keys',type=int,default=1000)
    p.add_argument('--operations',type=int,default=10000)
    p.add_argument('--value-bytes',type=int,default=1024)
    p.add_argument('--read-ratio',type=float,default=.95)
    a=p.parse_args()
    if not (1<=a.clients<=128 and 1<=a.keys<=1000000 and 1<=a.operations<=1000000
            and 1<=a.value_bytes<=4*1024*1024 and 0<=a.read_ratio<=1):
        p.error('invalid workload bounds')
    password=os.environ.get(a.password_env)
    prefix='rustcache-bench:'+uuid.uuid4().hex+':'
    payload=b'x'*a.value_bytes
    def connect():
        c=Client(a.port)
        if password and c.cmd('AUTH',password)!=b'OK':
            c.close();raise RuntimeError('authentication failed')
        return c
    def key(i):return prefix+str(i)
    loaded=0
    try:
        with connect() as c:
            for i in range(a.keys):
                if c.cmd('SET',key(i),payload)!=b'OK':raise RuntimeError('preload failed')
                loaded+=1
        def worker(n):
            rng=random.Random(n)
            lat=[];errors=0;misses=0
            with connect() as c:
                for _ in range(a.operations//a.clients+(n<a.operations%a.clients)):
                    k=key(rng.randrange(a.keys));read=rng.random()<a.read_ratio
                    start=time.perf_counter_ns()
                    result=c.cmd('GET',k) if read else c.cmd('SET',k,payload)
                    lat.append((time.perf_counter_ns()-start)/1e6)
                    if read and result is None:misses+=1
                    elif result!=(payload if read else b'OK'):errors+=1
            return lat,errors,misses
        start=time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.clients) as pool: results=list(pool.map(worker,range(a.clients)))
        elapsed=time.perf_counter()-start
        samples=sorted(x for lat,_,_ in results for x in lat)
        def quantile(q):return samples[max(0,int(q*len(samples)+.999999)-1)]
        errors=sum(e for _,e,_ in results)
        print(json.dumps({'operations':len(samples),'seconds':elapsed,'ops_per_sec':len(samples)/elapsed,
              'p50_ms':quantile(.50),'p95_ms':quantile(.95),'p99_ms':quantile(.99),
              'mean_ms':statistics.fmean(samples),'errors':errors,'read_misses':sum(m for _,_,m in results),
              'clients':a.clients,'keys':a.keys,'value_bytes':a.value_bytes,'read_ratio':a.read_ratio},indent=2))
        if errors:raise SystemExit(1)
    finally:
        with connect() as c:
            for i in range(0,loaded,100):c.cmd('DEL',*(key(j) for j in range(i,min(loaded,i+100))))

if __name__=='__main__':main()

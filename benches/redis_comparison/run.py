"""Run identical workloads against two isolated, already running servers."""
import argparse,pathlib,subprocess,sys
p=argparse.ArgumentParser()
p.add_argument('--redis-port',type=int,required=True)
p.add_argument('--rustcache-port',type=int,required=True)
a,extra=p.parse_known_args()
runner=pathlib.Path(__file__).resolve().parents[2]/'tests'/'benchmark.py'
for name,port in [('redis',a.redis_port),('rustcache',a.rustcache_port)]:
    print(name,flush=True)
    subprocess.run([sys.executable,str(runner),'--port',str(port),*extra],check=True)

"""Run identical workloads against isolated disk/hybrid RustCache instances."""
import argparse,pathlib,subprocess,sys
p=argparse.ArgumentParser()
p.add_argument('--disk-port',type=int,required=True)
p.add_argument('--hybrid-port',type=int,required=True)
a,extra=p.parse_known_args()
runner=pathlib.Path(__file__).resolve().parents[2]/'tests'/'benchmark.py'
for mode,port in [('disk',a.disk_port),('hybrid',a.hybrid_port)]:
    print(mode,flush=True)
    subprocess.run([sys.executable,str(runner),'--port',str(port),*extra],check=True)

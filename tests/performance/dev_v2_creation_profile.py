"""Check Dev V2 creation setting, default compatibility and persisted layout."""
import os,pathlib,subprocess,sys,tempfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import support
from support import Client
ROOT=pathlib.Path(__file__).resolve().parents[2]
CONFIG=str(ROOT/"deploy/rustcache.toml")
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def create(db,config):
    env={k:v for k,v in os.environ.items() if not k.startswith("RUSTCACHE_")}
    env.update(RUSTCACHE_DB=str(db),RUSTCACHE_STORAGE_FORMAT="v2",RUSTCACHE_PAGE_CACHE_MB="8")
    if config:env["RUSTCACHE_CONFIG"]=config
    subprocess.run([str(support.BIN),"--init-v2"],env=env,check=True,timeout=60)
def check(db,config,expected,override,write):
    extra={"RUSTCACHE_STORAGE_FORMAT":"v2","RUSTCACHE_CONFIG":config,
           "RUSTCACHE_V2_CHUNK_KB":override,"RUSTCACHE_PASSWORD_FILE":None,
           "RUSTCACHE_GROUP_COMMIT_US":"0","RUSTCACHE_PHYSICAL_HIGH_WATER_MB":"0",
           "RUSTCACHE_HOT_CACHE_MB":"8","RUSTCACHE_PAGE_CACHE_MB":"8"}
    p,port=support.start(db,"hybrid",16,extra)
    try:
        with Client(port) as c:
            require(c.cmd("AUTH","test-only")==b"OK","AUTH failed")
            info=dict(line.split(":",1) for line in c.cmd("INFO").decode().splitlines() if ":" in line)
            require(int(info["storage_chunk_bytes"])==expected*1024,"persisted chunk size changed")
            payload=b"x"*(245760+17)
            if write:require(c.cmd("SET","layout-check",payload)==b"OK","write failed")
            require(c.cmd("GET","layout-check")==payload,"payload mismatch")
    finally:
        if p.poll() is None:p.terminate()
        try:p.wait(timeout=30)
        except BaseException:
            if p.poll() is None:p.kill()
            p.wait();raise
        require(p.returncode==0,"shutdown failed")
def main():
    with tempfile.TemporaryDirectory() as tmp:
        for name,cfg,size in (("default",None,60),("dev",CONFIG,120)):
            db=pathlib.Path(tmp)/f"{name}.redb"
            create(db,cfg)
            check(db,cfg,size,None,True)
            check(db,cfg,size,"240",False)
            print(f"{name}: {size} KiB created, persisted layout unchanged after 240 KiB override, payload verified",flush=True)
if __name__=="__main__":main()

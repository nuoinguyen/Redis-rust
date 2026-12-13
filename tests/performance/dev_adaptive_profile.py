"""Verify the existing local Dev profile activates bounded adaptive grouping.
No performance threshold on shared CI; only routing and durable state.
"""
import concurrent.futures,pathlib,sys,tempfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import Client,start
ROOT=pathlib.Path(__file__).resolve().parents[2]

def stop(p):
    if p.poll() is None:p.terminate()
    try:p.wait(timeout=30)
    except BaseException:
        if p.poll() is None:p.kill()
        p.wait();raise
    assert p.returncode==0,p.returncode

def main():
    config=str(ROOT/"deploy/rustcache.toml")
    extra={"RUSTCACHE_CONFIG":config,"RUSTCACHE_STORAGE_FORMAT":"v1",
           "RUSTCACHE_GROUP_COMMIT_US":None,"RUSTCACHE_GROUP_COMMIT_MODE":None,
           "RUSTCACHE_PHYSICAL_HIGH_WATER_MB":None,"RUSTCACHE_DISK_EVICTION":None,
           "RUSTCACHE_PASSWORD_FILE":None}
    with tempfile.TemporaryDirectory() as tmp:
        db=pathlib.Path(tmp)/"profile.redb"
        p,port=start(db,"hybrid",16,extra)
        try:
            def writer(worker):
                with Client(port) as c:
                    assert c.cmd("AUTH","test-only")==b"OK"
                    for i in range(8):
                        key=f"profile:{worker}:{i}"
                        assert c.cmd("SET",key,key)==b"OK"
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(writer,range(4)))
            with Client(port) as c:
                assert c.cmd("AUTH","test-only")==b"OK"
                info=dict(line.split(":",1) for line in c.cmd("INFO").decode().splitlines() if ":" in line)
                assert int(info["group_writes"])==32,info
                assert int(info["group_commits"])>0,info
                assert int(info["group_admission_rejections"])==0,info
                print("group_writes=32 group_commits="+info["group_commits"])
        finally:stop(p)
        p,port=start(db,"hybrid",16,extra)
        try:
            with Client(port) as c:
                assert c.cmd("AUTH","test-only")==b"OK"
                keys=[f"profile:{w}:{i}" for w in range(4) for i in range(8)]
                assert c.cmd("MGET",*keys)==[k.encode() for k in keys]
            print("reopened: 32/32 acknowledged values verified")
        finally:stop(p)
if __name__=="__main__":main()

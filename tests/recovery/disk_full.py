"""Explicit destructive capacity test on an EMPTY dedicated small Linux tmpfs.

Never use a shared mount or production data. Tests filesystem ENOSPC, not NVMe
hardware faults or power-loss durability.
"""
import argparse, os, pathlib, subprocess, tempfile
from support import BIN, Client, start, init_v2
MIB=1024*1024
FMT=os.getenv('RUSTCACHE_TEST_FORMAT','v1')

def validate(root):
    if not root.is_dir() or not os.path.ismount(root) or root==pathlib.Path('/'):
        raise RuntimeError('requires a separate mounted filesystem')
    r=subprocess.run(['findmnt','-n','-o','FSTYPE','--mountpoint',str(root)],
                     check=True,capture_output=True,text=True)
    if r.stdout.strip()!='tmpfs':raise RuntimeError('requires disposable tmpfs')
    st=os.statvfs(root)
    if not 32*MIB<=st.f_blocks*st.f_frsize<=128*MIB or any(root.iterdir()):
        raise RuntimeError('mount must be empty and between 32 and 128 MiB')

def value(i):
    return i.to_bytes(8,'big')*(MIB//8)

def run(root):
    validate(root)
    with tempfile.TemporaryDirectory(dir=root) as directory:
        path=pathlib.Path(directory)
        reserve=path/'recovery.reserve'
        with reserve.open('wb') as f:os.posix_fallocate(f.fileno(),0,8*MIB)
        db=path/'test.redb'
        if FMT=='v2':init_v2(db)
        opts={'RUSTCACHE_STORAGE_FORMAT':FMT,'RUSTCACHE_PHYSICAL_HIGH_WATER_MB':'0','RUSTCACHE_DISK_EVICTION':'noeviction',
              'RUSTCACHE_CLEANUP_MS':'60000'}
        ack=[];failed=None;reason=None
        p,port=start(db,'disk',1024,opts)
        try:
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                for i in range(256):
                    reply=c.cmd('SET',f'key:{i}',value(i))
                    if reply==b'OK':ack.append(i)
                    elif isinstance(reply,tuple) and reply[0]=='error':
                        failed=i;reason=reply[1];break
                    else:raise AssertionError(reply)
                assert failed is not None and ack,'expected exhaustion after successful writes'
                st=os.statvfs(root);free=st.f_bavail*st.f_frsize
                assert (b'no space left' in reason.lower() or b'enospc' in reason.lower()
                        or free<=2*MIB),(reason,free)
                print(f'acknowledged={len(ack)} failed={failed} error={reason!r} free_bytes={free}')
        finally:
            if p.poll() is None:p.kill()
            p.wait();reserve.unlink()
        env={**os.environ,'RUSTCACHE_DB':str(db),'RUSTCACHE_STORAGE_FORMAT':FMT}
        checked=subprocess.run([str(BIN),'--check'],env=env,check=True,capture_output=True,timeout=60)
        assert b'integrity=ok' in checked.stdout,checked.stdout
        p,port=start(db,'disk',1024,opts)
        try:
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                for i in ack:assert c.cmd('GET',f'key:{i}')==value(i),f'lost acknowledged key {i}'
                # An ambiguous commit may be present or absent, never partial.
                assert c.cmd('GET',f'key:{failed}') in (None,value(failed))
                assert c.cmd('SET','recovery-write','ok')==b'OK'
                assert c.cmd('GET','recovery-write')==b'ok'
        finally:
            if p.poll() is None:p.kill()
            p.wait()
        print('ENOSPC restart and acknowledged-data integrity: PASS')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mount',required=True,type=pathlib.Path)
    run(parser.parse_args().mount.resolve())

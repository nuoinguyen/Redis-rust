import fcntl,os,pathlib,sys,tempfile,time,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import BIN,Client,start,init_v2
from offline_backup import backup,restore,hash_file
SHA='a'*40
FMT=os.getenv('RUSTCACHE_TEST_FORMAT','v1')
class BackupTests(unittest.TestCase):
    def test_real_binary_backup_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);source=root/'source.redb';target=root/'restored.redb';archive=root/'backup'
            value=b'\x00\xff'*524288
            if FMT=='v2':init_v2(source)
            opts={'RUSTCACHE_STORAGE_FORMAT':FMT,'RUSTCACHE_CLEANUP_MS':'60000'}
            p,port=start(source,'disk',16,opts)
            try:
                with Client(port) as c:
                    self.assertEqual(c.cmd('AUTH','test-only'),b'OK')
                    self.assertEqual(c.cmd('SET','binary',value),b'OK')
                    self.assertEqual(c.cmd('SET','ttl','value','EX',600),b'OK')
                    self.assertEqual(c.cmd('SET','expired','gone','PX',10),b'OK')
                    time.sleep(.03)
                p.terminate();self.assertEqual(p.wait(timeout=30),0)
            finally:
                if p.poll() is None:p.kill();p.wait()
            original=hash_file(source)
            with source.open('rb') as locked:
                fcntl.flock(locked,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(ValueError):backup(BIN,source,root/'locked',8,SHA,FMT)
            self.assertFalse((root/'locked').exists())
            m=backup(BIN,source,archive,8,SHA,FMT)
            self.assertEqual(hash_file(source),original)
            self.assertTrue(m['complete'])
            self.assertEqual(m['source_copy']['sha256'],original)
            with self.assertRaises(FileExistsError):backup(BIN,source,archive,8,SHA,FMT)
            with self.assertRaises(ValueError):restore(BIN,archive,source,SHA,8,FMT)
            with self.assertRaises(ValueError):restore(BIN,archive,target,'b'*40,8,FMT)
            self.assertFalse(target.exists())
            with self.assertRaises(ValueError):restore(BIN,archive,target,SHA,8,'v1' if FMT=='v2' else 'v2')
            self.assertFalse(target.exists())
            result=restore(BIN,archive,target,SHA,8,FMT)
            self.assertEqual(result['storage_format'],FMT)
            self.assertEqual(result['integrity'],m['integrity'])
            self.assertEqual(hash_file(target),result['restored_sha256'])
            p,port=start(target,'hybrid',16,opts)
            try:
                with Client(port) as c:
                    self.assertEqual(c.cmd('AUTH','test-only'),b'OK')
                    self.assertEqual(c.cmd('GET','binary'),value)
                    self.assertEqual(c.cmd('GET','ttl'),b'value')
                    self.assertTrue(0<c.cmd('TTL','ttl')<=600)
                    self.assertIsNone(c.cmd('GET','expired'))
                    self.assertEqual(c.cmd('SET','after-restore','ok'),b'OK')
                p.terminate();self.assertEqual(p.wait(timeout=30),0)
            finally:
                if p.poll() is None:p.kill();p.wait()
            self.assertEqual(hash_file(source),original)
            with (archive/'database.redb').open('r+b') as out:
                out.seek(0);b=out.read(1);out.seek(0);out.write(bytes([b[0]^1]))
            corrupt=root/'corrupt-restore.redb'
            with self.assertRaises(ValueError):restore(BIN,archive,corrupt,SHA,8,FMT)
            self.assertFalse(corrupt.exists())
if __name__=='__main__':unittest.main()

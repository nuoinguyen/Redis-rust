"""Small real-process runner regression. Never hardware acceptance."""
import pathlib,shutil,tempfile,unittest
from nvme_matrix import ENGINES,run_case,validate_profile,summary,storage_identity,tuning_cases,executable_digest,running_executable,owns_loopback_listener
class MatrixTests(unittest.TestCase):
    def test_profile_and_quantiles(self):
        validate_profile(2,64,128,64)
        for args in ((0,64,128,64),(2,65,128,64),(2,64,65537,64),(2,64,128,31)):
            with self.assertRaises(ValueError):validate_profile(*args)
        validate_profile(2,64,1024*1024,64,True)
        with self.assertRaises(ValueError):validate_profile(2,64,1024*1024+1,64,True)
        self.assertEqual(set(tuning_cases()),{(c,p) for c in (60,120,240) for p in (16,64)})
        self.assertEqual(summary([3,1,2])['p99_ms'],3)
        self.assertIsNone(summary([]))
    def test_running_executable_rejects_wrong_digest(self):
        import os
        expected=executable_digest(pathlib.Path('/proc/self/exe'))
        self.assertEqual(running_executable(os.getpid(),expected),expected)
        with self.assertRaises(ValueError):running_executable(os.getpid(),'0'*64)
    def test_loopback_listener_ownership(self):
        import os,socket,subprocess,sys
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            port=listener.getsockname()[1]
            self.assertFalse(owns_loopback_listener(os.getpid(),port))
            listener.listen(1)
            self.assertTrue(owns_loopback_listener(os.getpid(),port))
            # A live unrelated process shares the network namespace but
            # must not be mistaken for the actual listener owner.
            with subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']) as other:
                try:self.assertFalse(owns_loopback_listener(other.pid,port))
                finally:other.terminate();other.wait(timeout=5)
        self.assertFalse(owns_loopback_listener(os.getpid(),port))
    def test_real_small_processes(self):
        binary=pathlib.Path('target/release/rustcache').resolve(strict=True)
        redis=pathlib.Path(shutil.which('redis-server')).absolute()
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            for engine in ENGINES:
                for pipeline in (1,16):
                    folder=root/f'{engine}-{pipeline}';folder.mkdir()
                    with self.subTest(engine=engine,pipeline=pipeline):
                        row=run_case(folder,root/(folder.name+'.log'),binary,redis,engine,'hot80',.8,pipeline,2,64,128,64)
                    expected=executable_digest(redis if engine==ENGINES[0] else binary)
                    self.assertEqual(row['started_executable_sha256'],expected)
                    self.assertEqual(row['restarted_executable_sha256'],expected)
                    self.assertEqual(row['operations'],64)
                    self.assertEqual(row['recovered_records'],64)
                    self.assertEqual(row['errors'],0)
                    self.assertEqual(row['latency']['count'],64)
                    self.assertEqual(row['logical_payload_bytes'],64*128)
                    self.assertEqual(row['read_payload_bytes']+row['write_payload_bytes'],64*128)
                    self.assertGreater(row['allocated_to_payload_ratio'],0)
if __name__=='__main__':unittest.main()

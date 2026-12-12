import os,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from runtime_local_guard import guarded_run,observe,validate_host_guard

class Tests(unittest.TestCase):
    def test_real_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            with (root/'log').open('w') as log:
                out=guarded_run([sys.executable,'-E','-c','print("child")'],
                    cwd=root,env=os.environ.copy(),stdout=log,timeout=10,
                    host_path=root,reserve_bytes=1,interval=.05)
            self.assertGreaterEqual(out['samples'],3)
            self.assertEqual((root/'log').read_text().strip(),'child')
    def test_breach_interrupts_real_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            child='import time; time.sleep(30)'
            with (root/'log').open('w') as log,patch('runtime_local_guard.observe',
                    side_effect=[100,100,ValueError('reserve breached')]):
                with self.assertRaisesRegex(ValueError,'reserve breached'):
                    guarded_run([sys.executable,'-E','-c',child],cwd=root,env=os.environ.copy(),
                        stdout=log,timeout=10,host_path=root,reserve_bytes=1,interval=.1,grace=1)
    def test_real_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            with (root/'log').open('w') as log:
                with self.assertRaises(subprocess.CalledProcessError):
                    guarded_run([sys.executable,'-E','-c','raise SystemExit(7)'],
                        cwd=root,env=os.environ.copy(),stdout=log,timeout=10,
                        host_path=root,reserve_bytes=1,interval=.05)
    def test_recorded_guard_validation(self):
        reserve=20*1024**3
        valid=dict(status='OBSERVED_ABOVE_RESERVE',reserve_bytes=reserve,
            minimum_observed_free_bytes=reserve+1,samples=3,interval_seconds=2,
            hardware_attestation='NOT_VERIFIED')
        self.assertEqual(validate_host_guard(valid,reserve),valid)
        for change in ({'minimum_observed_free_bytes':reserve-1},{'reserve_bytes':1},
                       {'samples':2},{'samples':True},{'interval_seconds':True},
                       {'interval_seconds':float('nan')},{'hardware_attestation':'PASS'},
                       {'status':'PASS'},{'unexpected':1}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                validate_host_guard(dict(valid,**change),reserve)
        with self.assertRaises(ValueError):validate_host_guard(valid,reserve+1)
    def test_observe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            with self.assertRaises(ValueError):observe(root,root.stat().st_dev+1,1)
            with self.assertRaises(ValueError):observe(root,root.stat().st_dev,10**30)

if __name__=='__main__':unittest.main()

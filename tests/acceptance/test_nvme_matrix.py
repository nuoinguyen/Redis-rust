"""Small real-process runner regression. Never hardware acceptance."""
import pathlib,shutil,tempfile,unittest
from nvme_matrix import ENGINES,run_case,validate_profile,summary,storage_identity
class MatrixTests(unittest.TestCase):
    def test_profile_and_quantiles(self):
        validate_profile(2,64,128,64)
        for args in ((0,64,128,64),(2,65,128,64),(2,64,65537,64),(2,64,128,31)):
            with self.assertRaises(ValueError):validate_profile(*args)
        self.assertEqual(summary([3,1,2])['p99_ms'],3)
        self.assertIsNone(summary([]))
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
                    self.assertEqual(row['operations'],64)
                    self.assertEqual(row['recovered_records'],64)
                    self.assertEqual(row['errors'],0)
                    self.assertEqual(row['latency']['count'],64)
if __name__=='__main__':unittest.main()

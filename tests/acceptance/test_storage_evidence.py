import json,pathlib,tempfile,unittest
from storage_evidence import space,ratio,analyze,integer,MIB
class StorageEvidenceTests(unittest.TestCase):
    def test_space_distinguishes_apparent_and_allocated(self):
        row=space({'allocated_file_bytes':2*MIB,'file_length_bytes':4*MIB},MIB)
        self.assertEqual(row['allocated_per_logical'],2)
        self.assertEqual(row['apparent_per_logical'],4)
        self.assertIsNone(space({'allocated_file_bytes':4096,'file_length_bytes':4096},0)['allocated_per_logical'])
        for bad in (None,-1,True,1.0):
            with self.assertRaises(ValueError):integer(bad,'bad')
        with self.assertRaises(ValueError):ratio(2,4,'wrong ratio')
        with self.assertRaises(ValueError):ratio(float('nan'),4,'invalid ratio')
    def test_manifest_missing_stale_partial(self):
        sha='a'*40
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            with self.assertRaises(OSError):analyze(root,sha)
            manifest=root/'acceptance-evidence.json'
            for fixture in ({'sha':'b'*40,'complete':True},{'sha':sha,'complete':False},
                            {'sha':sha,'complete':True,'artifacts':[]}):
                manifest.write_text(json.dumps(fixture))
                with self.assertRaises(ValueError):analyze(root,sha)
if __name__=='__main__':unittest.main()

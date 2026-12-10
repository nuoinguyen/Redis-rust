import json,pathlib,tempfile,unittest
from evidence import validate,accounting,latency,matrix,validate_soak
class EvidenceTests(unittest.TestCase):
    def test_missing_partial_stale_and_duplicate(self):
        sha='a'*40
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            result=validate(root,sha)
            self.assertFalse(result['complete'])
            self.assertEqual(len(result['artifacts']),7)
            p=root/'ambiguous-ack-results.json'
            for fixture in ({'sha':'b'*40,'complete':True},{'sha':sha,'complete':False},
                            {'sha':sha,'complete':True,'trials':[]}):
                p.write_text(json.dumps(fixture))
                self.assertEqual(validate(root,sha)['artifacts'][0]['status'],'FAIL')
            with self.assertRaises(ValueError):matrix([{'a':1},{'a':1}],['a'],{(1,),(2,)})
    def test_soak_rejects_short_or_stale_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'soak.json';sha='a'*40
            for x in ({'sha':'b'*40,'complete':True},
                      {'sha':sha,'complete':False},
                      {'sha':sha,'complete':True,'workers':4,'verified_records':77,'kill_exit_code':137,'duration_requested_seconds':15}):
                p.write_text(json.dumps(x))
                with self.assertRaises(ValueError):validate_soak(p,sha)
    def test_memory_and_latency(self):
        x={'limit_bytes':100,'swap_limit_bytes':0,'peak_bytes':104,'current_bytes':99,'events':{}}
        accounting(x,100,4)
        with self.assertRaises(ValueError):accounting(x,100,0)
        x['events']['oom_kill']=1
        with self.assertRaises(ValueError):accounting(x,100,4)
        with self.assertRaises(ValueError):latency({'p50_ms':2,'p95_ms':1,'p99_ms':3})
        with self.assertRaises(ValueError):latency({'p50_ms':1,'p95_ms':2,'p99_ms':float('nan')})
if __name__=='__main__':unittest.main()

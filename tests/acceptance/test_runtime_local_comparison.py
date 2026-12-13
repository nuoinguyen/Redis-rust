import unittest
from unittest.mock import patch
from runtime_local_comparison import *

class Tests(unittest.TestCase):
    def test_case_rotation_and_coverage(self):
        first=case_plan(0)
        self.assertEqual(len(first),12)
        self.assertEqual(len(set(first)),12)
        for i in range(1,3):
            self.assertEqual(set(first),set(case_plan(i)))
            self.assertNotEqual(first,case_plan(i))
    def test_summary(self):
        def rows(speed):
            return [dict(engine=e,distribution=d,read_ratio=r,pipeline=p,
                ops_per_sec=speed if e==ENGINES[0] else speed*2,
                latency={'p99_ms':4},process_after={'hwm_bytes':1024},
                allocated_to_payload_ratio=2) for e,d,r,p in case_plan(0)]
        # Test aggregation separately; real rows use the frozen row validator.
        with patch('runtime_local_comparison.compare') as validate:
            result=summarize([rows(100),rows(200)])
            self.assertEqual(validate.call_count,2)
            self.assertEqual(len(result),12)
            hybrid=next(r for r in result if r['engine']==ENGINES[2])
            self.assertEqual(hybrid['ops_per_sec']['median'],300)
            self.assertEqual(hybrid['relative_to_redis']['ops_per_sec'],2)
    def test_identity(self):
        row=dict(engine=ENGINES[0],distribution='uniform',read_ratio=.5,pipeline=1,
            started_executable_sha256='a'*64,restarted_executable_sha256='b'*64)
        with self.assertRaises(ValueError):
            verify_case(row,(ENGINES[0],'uniform',.5,1),'c'*64,'a'*64)

if __name__=='__main__':unittest.main()

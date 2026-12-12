import copy,unittest
from runtime_local_execution import disk_fields,schedule

class Tests(unittest.TestCase):
    def test_probe_parser(self):
        raw='file_length_bytes=100\nallocated_file_bytes=512\nfilesystem_available_bytes=1024'
        self.assertEqual(disk_fields(raw)['filesystem_available_bytes'],1024)
        for bad in (raw+'\nfile_length_bytes=100',raw.replace('1024','-1'),raw.replace('1024','1.5'),
                    raw.replace('allocated_file_bytes','other'),raw+'\nextra=1'):
            with self.subTest(bad=bad),self.assertRaises(ValueError):disk_fields(bad)
    def test_stop_on_resource_limit(self):
        called=[];snapshots=[]
        def observe(level):return {'status':'ELIGIBLE_PLAN_ONLY' if level=='L0' else 'BLOCKED'}
        def execute(level):
            called.append(level)
            return {'status':'RAW_CONTENT_VALIDATED','resource_cleanup':'PASS'}
        rows=schedule(['L0','L1','L2'],observe,execute,lambda r:snapshots.append(copy.deepcopy(r)))
        self.assertEqual(called,['L0'])
        self.assertEqual([r['status'] for r in rows],['PASS','SKIPPED_RESOURCE','NOT_RUN'])
        self.assertEqual(snapshots[0][0]['status'],'NOT_RUN')
    def test_stop_on_failure_or_invalid_cleanup(self):
        for mode in ('exception','invalid'):
            calls=[];snapshots=[]
            def execute(level):
                calls.append(level)
                if mode=='exception':raise RuntimeError('test workload failure')
                return {'status':'RAW_CONTENT_VALIDATED','resource_cleanup':'FAIL'}
            with self.assertRaises((ValueError,RuntimeError)):
                schedule(['L0','L1'],lambda _: {'status':'ELIGIBLE_PLAN_ONLY'},execute,
                         lambda r:snapshots.append(copy.deepcopy(r)))
            self.assertEqual(calls,['L0'])
            self.assertEqual([r['status'] for r in snapshots[-1]],['FAIL','NOT_RUN'])
    def test_requested_profiles(self):
        rows=schedule(['L0','L1'],lambda _: {'status':'ELIGIBLE_PLAN_ONLY'},
            lambda _: {'status':'RAW_CONTENT_VALIDATED','resource_cleanup':'PASS'},lambda _:None)
        self.assertEqual([r['status'] for r in rows],['PASS','PASS'])

if __name__=='__main__':unittest.main()

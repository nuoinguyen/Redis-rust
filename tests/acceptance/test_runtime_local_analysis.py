import copy,hashlib,json,pathlib,tempfile,unittest
from runtime_local_analysis import *
from test_runtime_local_acceptance import fixture

def write(root,levels,partial=False):
    root.mkdir()
    inv={'containers':[],'volumes':[]}
    wrapper=dict(scope='LOCAL_DEVELOPMENT_ONLY',release_authorized=False,candidate_sha=SHA,
        experiment_source_sha=EXPERIMENT_SHA,experiment_run_id=EXPERIMENT_RUN,image_id=PHYSICAL_IMAGE,
        evidence_verification='PASS',provenance_verification='LIVE_GITHUB_PASS',resource_cleanup='PASS',
        status='PARTIAL_OR_BLOCKED' if partial else 'PASS_REQUESTED_PROFILES',peak_tolerance_mib=0,
        docker_resources_before=copy.deepcopy(inv),docker_resources_after=copy.deepcopy(inv),
        platform={'host':'x86_64','daemon':'amd64','image':'amd64','architecture_mismatch':False,'native_performance_claim':False},
        initial_preflight={'docker':{'NCPU':4,'MemTotal':4*1024*MIB}},profiles=[])
    for level in levels:
        if partial and level==levels[-1]:
            wrapper['profiles'].append({'level':level,'status':'SKIPPED_RESOURCE'});break
        x=fixture(level);folder=root/level;folder.mkdir()
        raw=json.dumps(x).encode();(folder/'dataset.raw.json').write_bytes(raw)
        row=validate_raw(x,level,0);m=metrics(x,level,0)
        row.update(raw_sha256=hashlib.sha256(raw).hexdigest(),resource_cleanup='PASS',docker_resources_after=copy.deepcopy(inv),
                   **{k:m[k] for k in ('peak_bytes','allocated_file_bytes','logical_bytes')})
        wrapper['profiles'].append({'level':level,'status':'PASS','result':row})
    (root/'local-acceptance.json').write_text(json.dumps(wrapper))
    return wrapper

class Tests(unittest.TestCase):
    def test_trends(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'run';write(root,list(PROFILES))
            a=analyze(root)
            self.assertEqual(len(a['results']),5)
            self.assertEqual(a['trends'][1]['scope'],'FIXED_CAP_DATASET_TREND')
            self.assertEqual(a['trends'][2]['scope'],'MIXED_PROFILE_OBSERVATION')
            self.assertEqual(a['results'][2]['dataset_to_memory_ratio'],10)
            self.assertEqual(a['performance_policy'],'NOT_EVALUATED')
            self.assertFalse(a['release_authorized'])
    def test_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'run';write(root,['L0','L1'],True)
            a=analyze(root);self.assertEqual(len(a['results']),1)
            self.assertEqual(a['unexecuted_profiles'],[{'level':'L1','status':'SKIPPED_RESOURCE'}])
    def test_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'run';w=write(root,['L0','L1'])
            p=root/'local-acceptance.json'
            for change in ('hash','metrics','cleanup','order','state','boolean'):
                x=copy.deepcopy(w)
                if change=='hash':x['profiles'][0]['result']['raw_sha256']='0'*64
                if change=='metrics':x['profiles'][0]['result']['write_p99_ms']=999
                if change=='cleanup':x['profiles'][0]['result']['docker_resources_after']['volumes'].append('leftover')
                if change=='order':x['profiles'].reverse()
                if change=='state':x['status']='FAIL'
                if change=='boolean':x['release_authorized']=0
                p.write_text(json.dumps(x))
                with self.subTest(change=change),self.assertRaises(ValueError):analyze(root)
            p.write_text(json.dumps(w))
            raw=root/'L0'/'dataset.raw.json';raw.write_bytes(raw.read_bytes()+b' ')
            with self.assertRaises(ValueError):analyze(root)
    def test_guard_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'run';w=write(root,['L0'])
            self.assertEqual(analyze(root)['results'][0]['host_space_guard']['status'],'NOT_RECORDED')
            p=root/'local-acceptance.json';reserve=20*1024**3
            w['host_guard_reserve_bytes']=reserve
            p.write_text(json.dumps(w))
            with self.assertRaises(ValueError):analyze(root)
            guard=dict(status='OBSERVED_ABOVE_RESERVE',reserve_bytes=reserve,
                minimum_observed_free_bytes=reserve+1,samples=3,interval_seconds=2,
                hardware_attestation='NOT_VERIFIED')
            w['profiles'][0]['result']['host_space_guard']=guard
            p.write_text(json.dumps(w))
            self.assertEqual(analyze(root)['results'][0]['host_space_guard'],guard)
            guard['minimum_observed_free_bytes']=reserve-1
            p.write_text(json.dumps(w))
            with self.assertRaises(ValueError):analyze(root)
    def test_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'run';write(root,['L0'])
            a=analyze(root);b=copy.deepcopy(a)
            with self.assertRaises(ValueError):compare_repeat(a,b)
            b['wrapper_sha256']='1'*64
            with self.assertRaises(ValueError):compare_repeat(a,b)
            b['results'][0]['raw_sha256']='2'*64
            self.assertEqual(compare_repeat(a,b)['scope'],'SAME_IMAGE_REPEAT_OBSERVATION')
            b['environment']['docker']['NCPU']=8
            with self.assertRaises(ValueError):compare_repeat(a,b)
    def test_zero_baseline(self):
        a=metrics(fixture(),'L0',0);b=copy.deepcopy(a)
        a['read_latency']['p99_ms']=0
        self.assertIsNone(delta(a,b)['read_p99_ms']['relative_change_percent'])

if __name__=='__main__':unittest.main()

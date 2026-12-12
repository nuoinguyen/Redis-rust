import copy,hashlib,json,pathlib,tempfile,unittest
from runtime_local_quality import *
from test_runtime_local_comparison_review import write as native_fixture
from test_runtime_local_analysis import write as dataset_fixture

def policy_fixture():
    return dict(schema=1,scope='LOCAL_NATIVE_AB',policy_id='synthetic test only',
        baseline_sha=SHA,candidate_sha='d'*40,workload_sha=SHA,
        targets=[dict(zip(FIELDS,case),**dict.fromkeys(METRICS,10)) for case in case_plan(0)])

def policy_bytes(p):
    raw=json.dumps(p).encode();return raw,hashlib.sha256(raw).hexdigest()

class Tests(unittest.TestCase):
    def test_policy_contract(self):
        p=policy_fixture()
        raw,h=policy_bytes(p)
        self.assertEqual(validate_policy(raw,h,SHA,'d'*40),p)
        for change in ('duplicate','missing','bool','wrong_sha','extra'):
            x=copy.deepcopy(p)
            if change=='duplicate':x['targets'][0]=x['targets'][1]
            if change=='missing':x['targets'].pop()
            if change=='bool':x['targets'][0]['max_p99_increase_pct']=False
            if change=='wrong_sha':x['candidate_sha']='a'*40
            if change=='extra':x['approved']=True
            raw,h=policy_bytes(x)
            with self.subTest(change=change),self.assertRaises(ValueError):
                validate_policy(raw,h,SHA,'d'*40)
        raw,h=policy_bytes(p)
        with self.assertRaises(ValueError):validate_policy(raw,'0'*64,SHA,'d'*40)
    def test_missing_never_authorizes(self):
        x=consolidate()
        self.assertEqual(x['status'],'REVIEW_REQUIRED')
        self.assertFalse(x['release_authorized'])
        self.assertFalse(x['local_acceptance_authorized'])
        self.assertEqual(x['gates']['dataset']['status'],'NOT_RUN')
    def test_replay_and_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            native_fixture(root/'a');native_fixture(root/'b','d'*40,'e'*64,.5)
            dataset_fixture(root/'dataset',['L0','L1','L2'])
            p=policy_fixture()
            raw,h=policy_bytes(p);file=root/'policy.json';file.write_bytes(raw)
            x=consolidate(root/'dataset',root/'b',root/'a',file,h,True)
            self.assertEqual(x['gates']['dataset']['local_10x_milestone'],'RECORDED_CONTENT')
            self.assertEqual(x['gates']['candidate_ab']['status'],'PASS_CONTENT')
            # fixture HWM rises 50% including Redis controls, limit 10%.
            self.assertEqual(x['gates']['performance_policy']['status'],'FAIL')
            self.assertEqual(x['status'],'CONTENT_FAILURE')
            self.assertEqual(x['native_candidate_sha'],'d'*40)
            self.assertEqual(x['frozen_dataset_candidate_sha'],SHA)
            self.assertFalse(x['local_acceptance_authorized'])
            for row in p['targets']:
                row.update(dict.fromkeys(METRICS,100))
            raw,h=policy_bytes(p);file.write_bytes(raw)
            y=consolidate(root/'dataset',root/'b',root/'a',file,h,True)
            self.assertEqual(y['gates']['performance_policy']['status'],'PASS_CONTENT')
            self.assertEqual(y['status'],'REVIEW_REQUIRED')
            self.assertFalse(y['release_authorized'])
            bad=root/'b'/'r1-c1.json';bad.write_bytes(bad.read_bytes()+b' ')
            z=consolidate(native=root/'b')
            self.assertEqual(z['gates']['native']['status'],'FAIL')
    def test_partial_dataset_coverage_never_implies_full_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            for levels,completed in ((['L0','L1'],['L0']),(['L0'],[])):
                folder=root/str(len(levels));dataset_fixture(folder,levels,True)
                x=consolidate(dataset=folder);gate=x['gates']['dataset']
                self.assertEqual(gate['completed_profiles'],completed)
                self.assertEqual(gate['requested_profile_count'],len(levels))
                self.assertEqual(gate['requested_profiles_status'],'BLOCKED_RESOURCE')
                self.assertEqual(gate['unexecuted_profiles'],[{'level':levels[-1],'status':'SKIPPED_RESOURCE'}])
                self.assertEqual(gate['status'],'PASS_CONTENT' if completed else 'NOT_RUN')
                self.assertFalse(x['local_acceptance_authorized'])
                self.assertFalse(x['release_authorized'])
            dataset_fixture(root/'complete',['L0'])
            gate=consolidate(dataset=root/'complete')['gates']['dataset']
            self.assertEqual(gate['requested_profiles_status'],'PASS_CONTENT')
            self.assertEqual(gate['requested_profile_count'],1)
            self.assertEqual(gate['unexecuted_profiles'],[])
    def test_zero_baseline_not_evaluable(self):
        p=policy_fixture()
        rows=[dict(zip(FIELDS,case),metrics={m:{'relative_change_percent':0} for m in METRICS.values()})
              for case in case_plan(0)]
        rows[0]['metrics']['p99_ms']['relative_change_percent']=None
        self.assertEqual(evaluate_policy(p,dict(baseline_sha=SHA,candidate_sha='d'*40,results=rows))['status'],
                         'NOT_EVALUABLE')

if __name__=='__main__':unittest.main()

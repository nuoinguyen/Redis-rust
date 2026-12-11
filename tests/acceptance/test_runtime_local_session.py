import copy,pathlib,tempfile,unittest
from runtime_local_session import *
from test_runtime_local_analysis import write as dataset_fixture

class Tests(unittest.TestCase):
    def test_dataset_classification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            dataset_fixture(root/'a',['L0','L1','L2'])
            result=analyze(root/'a')
            self.assertEqual(classify_dataset(result,0,'L2'),'PASS_CONTENT')
            for code,level in ((2,'L2'),(0,'L1'),(1,'L2')):
                with self.assertRaises(ValueError):classify_dataset(result,code,level)
            dataset_fixture(root/'b',['L0','L1'],True)
            self.assertEqual(classify_dataset(analyze(root/'b'),2,'L1'),'BLOCKED_RESOURCE')
            with self.assertRaises(ValueError):classify_dataset(analyze(root/'b'),0,'L1')
    def test_stop_and_optional(self):
        for mode in ('FAIL','BLOCKED_RESOURCE','INTERRUPTED','PASS_CONTENT'):
            calls=[];history=[]
            stages=[dict(name=k,status='NOT_REQUESTED' if k=='native' else 'NOT_RUN') for k in STAGES]
            def execute(k):
                calls.append(k)
                if k=='stability':
                    if mode=='FAIL':raise ValueError('bad raw')
                    if mode=='INTERRUPTED':raise KeyboardInterrupt
                    return {'status':mode}
                return {'status':'PASS_CONTENT'}
            run_stages(stages,execute,lambda x:history.append(copy.deepcopy(x)))
            self.assertEqual(stages[0]['status'],'PASS_CONTENT')
            self.assertEqual(stages[1]['status'],mode)
            self.assertEqual(stages[2]['status'],'NOT_REQUESTED')
            self.assertEqual(calls,['dataset','stability']+(['security_register'] if mode=='PASS_CONTENT' else []))
            self.assertEqual(stages[3]['status'],'PASS_CONTENT' if mode=='PASS_CONTENT' else 'NOT_RUN')
            self.assertEqual(history[0][0]['status'],'NOT_RUN')
    def test_atomic_report_and_path_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            file=root/'session.json'
            publish(file,{'status':'RUNNING'});publish(file,{'status':'FAIL'})
            self.assertEqual(report_snapshot(file)[0],{'status':'FAIL'})
            with self.assertRaises(ValueError):disjoint(root,root/'child')
            with self.assertRaises(ValueError):disjoint(root/'child',root)
            disjoint(root/'a',root/'b')

    def test_independent_session_replay(self):
        import json
        from runtime_local_session_review import review
        from runtime_local_stability import validate_raw
        from runtime_local_analysis import safe_read
        from runtime_prune_full_scale import EXPERIMENT_SHA,EXPERIMENT_RUN,PHYSICAL_SCAN_SHA256
        from test_runtime_local_stability import fixture as stability_fixture
        from test_runtime_local_comparison_review import write as native_fixture
        from unittest.mock import patch
        for blocked,native in ((True,False),(True,True),(False,False),(False,True)):
            with self.subTest(blocked=blocked,native=native),tempfile.TemporaryDirectory() as tmp:
                root=pathlib.Path(tmp)
                guard=dict(status='OBSERVED_ABOVE_RESERVE',reserve_bytes=20*GIB,
                    minimum_observed_free_bytes=21*GIB,samples=3,interval_seconds=2,
                    hardware_attestation='NOT_VERIFIED')
                d=dataset_fixture(root/'dataset',['L0','L1'],partial=blocked)
                d['host_guard_reserve_bytes']=20*GIB
                for row in d['profiles']:
                    if row['status']=='PASS':row['result']['host_space_guard']=guard
                (root/'dataset'/'local-acceptance.json').write_text(json.dumps(d))
                a=analyze(root/'dataset')
                stages=[dict(name='dataset',status='BLOCKED_RESOURCE' if blocked else 'PASS_CONTENT',
                    exit_code=2 if blocked else 0,wrapper_sha256=a['wrapper_sha256'],
                    completed_profiles=[r['level'] for r in a['results']])]
                scan_path=root/'dataset'/'verified'/'producer'/'prune-experiment'/'derived-rescan.json'
                pending=dict(findings_count=26,security_approval='PENDING',release_authorized=False)
                if blocked:
                    stages.extend([dict(name='stability',status='NOT_RUN'),
                        dict(name='native',status='NOT_RUN' if native else 'NOT_REQUESTED'),
                        dict(name='security_register',status='NOT_RUN')])
                else:
                    folder=root/'stability';folder.mkdir()
                    raw=stability_fixture();publish(folder/'mixed.raw.json',raw)
                    _,rh=report_snapshot(folder/'mixed.raw.json')
                    sw=dict(schema=1,scope='LOCAL_STABILITY_ONLY',candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
                        experiment_source_sha=EXPERIMENT_SHA,experiment_run_id=EXPERIMENT_RUN,
                        derived_scan_sha256=PHYSICAL_SCAN_SHA256,release_authorized=False,complete=True,
                        evidence_verification='PASS',resource_cleanup='PASS',provenance_verification='LIVE_GITHUB_PASS',
                        docker_resources_before={'containers':[],'volumes':[]},
                        docker_resources_after={'containers':[],'volumes':[]},raw_sha256=rh,duration_seconds=65,
                        metrics=validate_raw(raw,65),host_space_guard=guard,host_guard_reserve_bytes=20*GIB)
                    publish(folder/'local-stability.json',sw)
                    stages.append(dict(name='stability',status='PASS_CONTENT',exit_code=0,
                        wrapper_sha256=review_stability(folder)['wrapper_sha256']))
                    if native:
                        native_fixture(root/'native')
                        stages.append(dict(name='native',status='PASS_CONTENT',exit_code=0,
                            wrapper_sha256=review_native(root/'native')['wrapper_sha256']))
                    else:stages.append(dict(name='native',status='NOT_REQUESTED'))
                    scan_path.parent.mkdir(parents=True)
                    publish(scan_path,{'synthetic':True})
                    publish(root/'security-register.json',pending)
                    stages.append(dict(name='security_register',status='PASS_CONTENT',
                        scan_sha256=report_snapshot(scan_path)[1],
                        register_sha256=report_snapshot(root/'security-register.json')[1],
                        findings_count=26,security_approval='PENDING'))
                q=consolidate(dataset=root/'dataset',stability=None if blocked else root/'stability',
                    native=root/'native' if native and not blocked else None)
                publish(root/'quality.json',q)
                w=dict(schema=2,scope='LOCAL_ACCEPTANCE_SESSION_ONLY',candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
                    local_acceptance_authorized=False,release_authorized=False,requested_max_level='L1',
                    requested_stability_seconds=65,requested_peak_tolerance_mib=0,native_requested=native,
                    requested_native_sha=SHA if native else None,requested_native_repeats=1 if native else None,
                    status='BLOCKED_RESOURCE' if blocked else 'REVIEW_REQUIRED',quality_status=q['status'],
                    quality_sha256=report_snapshot(root/'quality.json')[1],stages=stages)
                publish(root/'session.json',w)
                # Only the pinned scanner input is synthetic here; dataset,
                # stability, native and quality validators execute normally.
                with patch('runtime_local_session_review.register',return_value=pending) as reg:
                    self.assertEqual(review(root)['status'],'RESOURCE_BLOCKED_PREFIX_VALIDATED' if blocked
                        else 'SESSION_CONTENT_VALIDATED')
                    self.assertEqual(reg.call_count,0 if blocked else 1)
                    for change in ('order','approval','tolerance','coverage','digest','stage'):
                        bad=copy.deepcopy(w)
                        if change=='order':bad['stages'].reverse()
                        if change=='approval':bad['release_authorized']=True
                        if change=='tolerance':bad['requested_peak_tolerance_mib']=4
                        if change=='coverage':bad['requested_max_level']='L0'
                        if change=='digest':bad['quality_sha256']='0'*64
                        if change=='stage':bad['stages'][0]['completed_profiles']=[]
                        publish(root/'session.json',bad)
                        with self.subTest(change=change),self.assertRaises(ValueError):review(root)
                    publish(root/'session.json',w)
                    badq=copy.deepcopy(q);badq['external_gates']['security_approval']='PASS'
                    publish(root/'quality.json',badq)
                    bad=copy.deepcopy(w);bad['quality_sha256']=report_snapshot(root/'quality.json')[1]
                    publish(root/'session.json',bad)
                    with self.assertRaises(ValueError):review(root)
                    publish(root/'quality.json',q);publish(root/'session.json',w)
                    if not blocked:
                        publish(root/'security-register.json',dict(pending,security_approval='PASS'))
                        with self.assertRaises(ValueError):review(root)

if __name__=='__main__':unittest.main()

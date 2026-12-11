import copy,json,hashlib,pathlib,tempfile,unittest
from runtime_local_stability import *
from runtime_local_security_register import register

def fixture():
    mem=dict(limit_bytes=256*MIB,swap_limit_bytes=0,current_bytes=32*MIB,peak_bytes=64*MIB,events={'oom':0,'oom_kill':0})
    disk=dict(file_length_bytes=128*MIB,allocated_file_bytes=96*MIB,filesystem_available_bytes=6*GIB)
    before=dict(storage_format_version=2,request_admission_rejections=0,response_timeouts=0,
        commit_errors=0,group_admission_rejections=0,group_writes=0)
    return dict(sha=SHA,image_id=PHYSICAL_IMAGE,image_revision=SHA,complete=True,storage_format='v2',
        evidence_schema=2,duration_requested_seconds=65,workers=4,memory_mib=256,verified_records=77,
        kill_exit_code=137,elapsed_seconds=65,operations=1152,
        workers_result=[dict(worker=w,rounds=32,operations=288,max_ms=10,total_ms=100,
                             revisions=list(range(17,33))) for w in range(4)],
        initial_memory=copy.deepcopy(mem),before_kill_memory=copy.deepcopy(mem),
        after_restart_memory=copy.deepcopy(mem),initial_disk=copy.deepcopy(disk),
        before_kill_disk=copy.deepcopy(disk),after_restart_disk=copy.deepcopy(disk),
        periodic_memory=[dict(elapsed_seconds=t,**copy.deepcopy(mem),disk=copy.deepcopy(disk),
                         completed_rounds=[t//2]*4) for t in (30,60)],
        telemetry_before=before,telemetry_after=dict(before,group_writes=10,active_request_peak=4,storage_commit_uncertain=0))

class Tests(unittest.TestCase):
    def test_raw(self):
        x=fixture();self.assertEqual(validate_raw(x,65)['verified_records'],77)
        for mutate in (lambda y:y.update(verified_records=76),
                       lambda y:y.update(image_id='wrong'),
                       lambda y:y.update(elapsed_seconds=999),
                       lambda y:y.update(audit_run_id=1),
                       lambda y:y['periodic_memory'][1]['events'].update(oom_kill=1),
                       lambda y:y['initial_disk'].update(filesystem_available_bytes=GIB),
                       lambda y:y['telemetry_after'].update(group_writes=0)):
            bad=copy.deepcopy(x);mutate(bad)
            with self.assertRaises(ValueError):validate_raw(bad,65)
    def test_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);x=fixture();raw=json.dumps(x).encode()
            (root/'mixed.raw.json').write_bytes(raw)
            w=dict(schema=1,scope='LOCAL_STABILITY_ONLY',candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
                experiment_source_sha=EXPERIMENT_SHA,experiment_run_id=EXPERIMENT_RUN,
                derived_scan_sha256=PHYSICAL_SCAN_SHA256,release_authorized=False,complete=True,
                evidence_verification='PASS',resource_cleanup='PASS',provenance_verification='LIVE_GITHUB_PASS',
                docker_resources_before={'containers':[],'volumes':[]},docker_resources_after={'containers':[],'volumes':[]},
                raw_sha256=hashlib.sha256(raw).hexdigest(),duration_seconds=65,metrics=validate_raw(x,65))
            file=root/'local-stability.json';file.write_text(json.dumps(w))
            self.assertEqual(review(root)['status'],'RAW_CONTENT_VALIDATED')
            self.assertEqual(review(root)['host_space_guard']['status'],'NOT_RECORDED')
            w['host_guard_reserve_bytes']=20*GIB;file.write_text(json.dumps(w))
            with self.assertRaises(ValueError):review(root)
            w['host_space_guard']=dict(status='OBSERVED_ABOVE_RESERVE',reserve_bytes=20*GIB,
                minimum_observed_free_bytes=20*GIB+1,samples=3,interval_seconds=2,
                hardware_attestation='NOT_VERIFIED')
            file.write_text(json.dumps(w))
            self.assertEqual(review(root)['host_space_guard'],w['host_space_guard'])
            w['host_space_guard']['reserve_bytes']=21*GIB;file.write_text(json.dumps(w))
            with self.assertRaises(ValueError):review(root)
            w['host_space_guard']['reserve_bytes']=20*GIB
            w['docker_resources_after']['volumes'].append('leftover');file.write_text(json.dumps(w))
            with self.assertRaises(ValueError):review(root)
    def test_register(self):
        packages=[dict(ID=f'p{i}@1',Name=f'p{i}') for i in range(12)]
        findings=[dict(PkgID=f'p{i%12}@1',PkgName=f'p{i%12}',InstalledVersion='1',
            VulnerabilityID=f'fixture-{i}',Severity=s,FixedVersion='',Status='unknown')
            for i,s in enumerate(['MEDIUM']*13+['LOW']*10+['UNKNOWN']*3)]
        x={'Metadata':{'ImageID':PHYSICAL_IMAGE},'Results':[{'Class':'os-pkgs','Packages':packages,'Vulnerabilities':findings}]}
        # Digest argument is only accepted from report_snapshot in the CLI.
        result=register(x,PHYSICAL_SCAN_SHA256)
        self.assertEqual(result['findings_count'],26)
        self.assertTrue(all(r['disposition']=='PENDING_REVIEW' for r in result['findings']))
        with self.assertRaises(ValueError):register(x,'0'*64)
        findings[0]['Severity']='HIGH'
        with self.assertRaises(ValueError):register(x,PHYSICAL_SCAN_SHA256)

if __name__=='__main__':unittest.main()

"""Independent validation of returned physical full-scale evidence.

Fetch original CI evidence again from the pinned successful workflow.
Replay the frozen validator on the submitted hardware raw report. No Docker,
no dataset writes, no independent attestation of the hardware operator.
"""
import argparse,json,pathlib,sys,tempfile,unittest
from runtime_prune_full_scale import (SHA,EXPERIMENT_SHA,EXPERIMENT_RUN,PHYSICAL_IMAGE,
    MIB,require,cmd,load,hashfile,collect_evidence,validate_dataset,require_assertions,validate_resource_cleanup,report_snapshot)

BINDINGS=('artifact_ids','image_id','archive_sha256','retained_archive_sha256',
          'derived_scan_sha256','security_status','producer_report_sha256',
          'soak_report_sha256','raw_soak_sha256','evidence_verification')

def check_equal(actual,expected,label):
    require(type(actual) is type(expected) and actual==expected,label+' mismatch')

def check_wrapper(wrapper,reference):
    for key,value in {'candidate_sha':SHA,'experiment_source_sha':EXPERIMENT_SHA,
                     'experiment_run_id':EXPERIMENT_RUN,'status':'EXPERIMENT_ONLY',
                     'mode':'FULL_SCALE','complete':True,'release_authorized':False,
                     'dataset_execution':'PASS'}.items():
        check_equal(wrapper[key],value,key)
    require(not any(k in wrapper for k in ('error','cleanup_error','cleanup_errors','resource_cleanup_error')),'hardware execution reported errors')
    check_equal(wrapper['resource_cleanup'],'PASS','resource cleanup')
    validate_resource_cleanup(wrapper['docker_resources_before'],wrapper['docker_resources_after'],wrapper['docker_resource_delta'])
    for key in BINDINGS:check_equal(wrapper[key],reference[key],key)
    require(reference['image_id']==PHYSICAL_IMAGE and reference['evidence_verification']=='PASS','unqualified reference')
    for item in (wrapper,reference):
        require(item['provenance_verification'] in ('LIVE_GITHUB_PASS','LIVE_GITHUB_PINNED_RETAINED_PASS'),'live provenance required')

def review_result(root,reference,tolerance,validator=validate_dataset):
    require_assertions()
    require(type(tolerance) is int and 0<=tolerance<=4,'invalid independently approved tolerance')
    wrapper_path=root/'physical-full-scale-experiment.json'
    raw_path=root/'physical-full-scale.raw.json'
    wrapper,wrapper_hash=report_snapshot(wrapper_path)
    raw,raw_hash=report_snapshot(raw_path)
    check_wrapper(wrapper,reference)
    check_equal(wrapper['dataset_sha256'],raw_hash,'dataset SHA-256')
    check_equal(raw['peak_overshoot_tolerance_bytes'],tolerance*MIB,'approved memory tolerance')
    dataset=validator(raw,PHYSICAL_IMAGE,tolerance)
    check_equal(wrapper['dataset_evidence'],dataset,'reconstructed dataset evidence')
    return {'candidate_sha':SHA,'experiment_source_sha':EXPERIMENT_SHA,'experiment_run_id':EXPERIMENT_RUN,
            'image_id':PHYSICAL_IMAGE,'hardware_wrapper_sha256':wrapper_hash,
            'dataset_sha256':raw_hash,'dataset_evidence':dataset,'approved_peak_tolerance_mib':tolerance,
            'verified_ci_bindings':{key:reference[key] for key in BINDINGS},
            'evidence_verification':'PASS','review_provenance_verification':reference['provenance_verification'],'hardware_execution_attestation':'NOT_VERIFIED',
            'security_approval':'PENDING','nvme_acceptance':'NOT_RUN',
            'release_authorized':False,'complete':True,
            'scope':'independent content validation; hardware origin and reviewer authorization are external'}

def run(a):
    require_assertions()
    candidate=a.candidate.resolve(strict=True)
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and
            not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),'frozen checkout not clean')
    sys.path[:0]=[str(candidate/'tests'),str(candidate/'tests/acceptance')]
    require(not a.result.is_symlink(),'symlink evidence root')
    root=a.result.resolve(strict=True);output=a.output.resolve()
    require(not output.is_relative_to(root) and not output.is_relative_to(candidate),'review output must be separate')
    require(0<=a.peak_tolerance_mib<=4,'invalid approved tolerance')
    retained=None
    if a.retained_evidence is not None:
        require(not a.retained_evidence.is_symlink(),'symlink retained evidence root')
        retained=a.retained_evidence.resolve(strict=True)
        require(not retained.is_relative_to(root) and not root.is_relative_to(retained),'reviewer evidence must be separate from hardware submission')
        require(not output.is_relative_to(retained),'review output must be separate from retained evidence')
    # Retained bytes must pass pinned hashes and live workflow checks.
    with tempfile.TemporaryDirectory(prefix='physical-result-review-') as tmp:
        reference={}
        collect_evidence(pathlib.Path(tmp),EXPERIMENT_SHA,EXPERIMENT_RUN,reference,retained=retained)
        result=review_result(root,reference,a.peak_tolerance_mib)
    with output.open('x') as f:json.dump(result,f,sort_keys=True,indent=2,allow_nan=False)
    print('Evidence content PASS; hardware origin and security approval remain external.')

class Tests(unittest.TestCase):
    def test_review(self):
        ref={k:'value-'+k for k in BINDINGS}
        ref.update(image_id=PHYSICAL_IMAGE,evidence_verification='PASS',artifact_ids={'producer':1,'soak':2},provenance_verification='LIVE_GITHUB_PASS')
        raw={'peak_overshoot_tolerance_bytes':0}
        result={'records':20480}
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);p=root/'physical-full-scale.raw.json'
            p.write_text(json.dumps(raw))
            w=root/'physical-full-scale-experiment.json'
            wrapper=dict(ref,candidate_sha=SHA,experiment_source_sha=EXPERIMENT_SHA,
                experiment_run_id=EXPERIMENT_RUN,status='EXPERIMENT_ONLY',mode='FULL_SCALE',
                complete=True,release_authorized=False,dataset_execution='PASS',
                dataset_sha256=hashfile(p),dataset_evidence=result,resource_cleanup='PASS',
                docker_resources_before={'containers':[],'volumes':['existing']},
                docker_resources_after={'containers':[],'volumes':['existing']},
                docker_resource_delta={'containers':{'added':[],'removed':[]},'volumes':{'added':[],'removed':[]}})
            w.write_text(json.dumps(wrapper))
            validator=lambda raw,iid,tol:result
            x=review_result(root,ref,0,validator)
            self.assertTrue(x['complete'])
            self.assertFalse(x['release_authorized'])
            self.assertEqual(x['hardware_execution_attestation'],'NOT_VERIFIED')
            for change in ({'mode':'EVIDENCE_ONLY'},{'dataset_execution':'NOT_RUN'},{'provenance_verification':'NOT_CHECKED_OFFLINE'},
                           {'raw_soak_sha256':'wrong'},{'cleanup_errors':[]},
                           {'dataset_evidence':{}},{'resource_cleanup':'FAIL'},{'docker_resources_after':{'containers':[],'volumes':['leftover']}},{'complete':False},{'release_authorized':True},
                           {'experiment_run_id':True}):
                w.write_text(json.dumps(dict(wrapper,**change)))
                with self.assertRaises(ValueError):review_result(root,ref,0,validator)
            w.write_text(json.dumps(wrapper))
            with self.assertRaises(ValueError):review_result(root,ref,1,validator)
            p.write_text(json.dumps(raw)+' ')
            with self.assertRaises(ValueError):review_result(root,ref,0,validator)
            # Even if the submitted wrapper hashes these ambiguous bytes,
            # duplicate JSON keys must not be accepted.
            p.write_text('{"peak_overshoot_tolerance_bytes":4,"peak_overshoot_tolerance_bytes":0}')
            w.write_text(json.dumps(dict(wrapper,dataset_sha256=hashfile(p))))
            with self.assertRaises(ValueError):review_result(root,ref,0,validator)
if __name__=='__main__':
    require_assertions()
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=pathlib.Path)
    p.add_argument('--result',type=pathlib.Path)
    p.add_argument('--retained-evidence',type=pathlib.Path)
    p.add_argument('--output',type=pathlib.Path)
    p.add_argument('--peak-tolerance-mib',type=int,default=0)
    p.add_argument('--self-test',action='store_true')
    a=p.parse_args()
    if a.self_test:unittest.main(argv=[sys.argv[0]])
    elif None in (a.candidate,a.result,a.output):p.error('candidate, result and output required')
    else:run(a)

"""Replay a finalized local session from raw evidence, without running workloads.

Only schema 2 complete or dataset-resource-blocked sessions are eligible.
Matching hashes and reconstructed content do not establish trusted execution.
"""
import argparse,json,pathlib
from runtime_prune_full_scale import SHA,PHYSICAL_IMAGE,require,require_assertions
from runtime_local_acceptance import GIB,PROFILES,exact,integer
from runtime_local_analysis import safe_read,same_value
from runtime_local_comparison_review import digest
from runtime_local_stability import DURATIONS
from runtime_local_quality import consolidate
from runtime_local_security_register import register
from runtime_local_session import STAGES,classify_dataset

def review(root):
    require_assertions()
    require(root.is_dir() and not root.is_symlink(),'invalid session root')
    w,h=safe_read(root,['session.json'])
    for k,v in dict(schema=2,scope='LOCAL_ACCEPTANCE_SESSION_ONLY',candidate_sha=SHA,
        image_id=PHYSICAL_IMAGE,release_authorized=False,local_acceptance_authorized=False,
        quality_status='REVIEW_REQUIRED').items():exact(w[k],v,k)
    require(w['status'] in ('REVIEW_REQUIRED','BLOCKED_RESOURCE'),'session not eligible for replay')
    require(not any(k in w for k in ('error','quality_error')),'session contains errors')
    require(type(w['requested_max_level']) is str and w['requested_max_level'] in PROFILES,
            'invalid requested profile')
    require(type(w['requested_stability_seconds']) is int and w['requested_stability_seconds'] in DURATIONS,
            'invalid requested stability duration')
    tolerance=integer(w['requested_peak_tolerance_mib'],'requested peak tolerance')
    require(tolerance<=4,'invalid requested peak tolerance')
    require(type(w['native_requested']) is bool,'invalid native request')
    if w['native_requested']:
        digest(w['requested_native_sha'],40)
        repeats=integer(w['requested_native_repeats'],'requested native repeats',1)
        require(repeats<=3,'invalid native repeats')
    else:
        exact(w['requested_native_sha'],None,'unrequested native SHA')
        exact(w['requested_native_repeats'],None,'unrequested native repeats')
    blocked=w['status']=='BLOCKED_RESOURCE'
    stages=w['stages']
    require(type(stages) is list and len(stages)==len(STAGES),'invalid stage count')
    exact([s['name'] for s in stages],list(STAGES),'stage order')
    expected_states=['BLOCKED_RESOURCE' if blocked else 'PASS_CONTENT',
        'NOT_RUN' if blocked else 'PASS_CONTENT',
        ('NOT_RUN' if blocked else 'PASS_CONTENT') if w['native_requested'] else 'NOT_REQUESTED',
        'NOT_RUN' if blocked else 'PASS_CONTENT']
    exact([s['status'] for s in stages],expected_states,'stage states')
    # Reconstruct every eligible stage from its original bytes, not from
    # caller-supplied quality metrics or pass flags.
    quality,qh=safe_read(root,['quality.json'])
    exact(qh,w['quality_sha256'],'quality report digest')
    fresh=consolidate(dataset=root/'dataset',
        stability=None if blocked else root/'stability',
        native=root/'native' if not blocked and w['native_requested'] else None)
    exact(fresh['status'],'REVIEW_REQUIRED','reconstructed quality status')
    same_value(quality,fresh,'reconstructed quality report')
    d=fresh['evidence']['dataset']
    exact(d['host_guard_reserve_bytes'],20*GIB,'dataset reserve')
    exact(d['environment']['peak_tolerance_mib'],tolerance,'dataset peak tolerance')
    require(all(r['host_space_guard']['status']=='OBSERVED_ABOVE_RESERVE' for r in d['results']),
            'missing dataset guard observation')
    code=2 if blocked else 0
    expected=[dict(name='dataset',status=classify_dataset(d,code,w['requested_max_level']),
        exit_code=code,wrapper_sha256=d['wrapper_sha256'],
        completed_profiles=[r['level'] for r in d['results']])]
    if blocked:
        expected += [dict(name=k,status=s) for k,s in zip(STAGES[1:],expected_states[1:])]
    else:
        s=fresh['evidence']['stability']
        exact(s['host_guard_reserve_bytes'],20*GIB,'stability reserve')
        exact(s['host_space_guard']['status'],'OBSERVED_ABOVE_RESERVE','stability guard')
        exact(s['metrics']['duration_seconds'],w['requested_stability_seconds'],'stability duration')
        expected.append(dict(name='stability',status='PASS_CONTENT',exit_code=0,wrapper_sha256=s['wrapper_sha256']))
        if w['native_requested']:
            n=fresh['evidence']['native']
            exact(n['candidate_sha'],w['requested_native_sha'],'native candidate SHA')
            exact(n['requested_repeats'],repeats,'native repeat count')
            expected.append(dict(name='native',status='PASS_CONTENT',exit_code=0,wrapper_sha256=n['wrapper_sha256']))
        else:expected.append(dict(name='native',status='NOT_REQUESTED'))
        raw,scan_hash=safe_read(root,['dataset','verified','producer','prune-experiment','derived-rescan.json'])
        actual,register_hash=safe_read(root,['security-register.json'])
        rebuilt=register(raw,scan_hash)
        same_value(actual,rebuilt,'reconstructed pending security register')
        expected.append(dict(name='security_register',status='PASS_CONTENT',scan_sha256=scan_hash,
            register_sha256=register_hash,findings_count=rebuilt['findings_count'],security_approval='PENDING'))
    same_value(stages,expected,'reconstructed stage records')
    return dict(scope='LOCAL_SESSION_CONTENT_REPLAY_ONLY',
        status='RESOURCE_BLOCKED_PREFIX_VALIDATED' if blocked else 'SESSION_CONTENT_VALIDATED',
        session_sha256=h,quality_sha256=qh,stages=expected,
        release_authorized=False,local_acceptance_authorized=False,security_approval='PENDING',
        hardware_attestation='NOT_VERIFIED',provenance='RECORDED_NOT_RECHECKED',
        caveat='Content replay only; not authenticated execution or independent human approval.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    value=review(a.result)
    with a.output.open('x') as f:json.dump(value,f,indent=2,allow_nan=False)
    return 2 if value['status']=='RESOURCE_BLOCKED_PREFIX_VALIDATED' else 0

if __name__=='__main__':raise SystemExit(main())

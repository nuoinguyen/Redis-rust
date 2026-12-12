"""Consolidate local evidence without granting acceptance or release authority.

Read-only content replay. A caller-supplied policy digest pins the bytes, not
the identity or authority of its approver. No network or workload execution.
"""
import argparse,hashlib,json,math,pathlib,re
from runtime_prune_full_scale import SHA,PHYSICAL_IMAGE,require,require_assertions,read_report_bytes,strict_report_json
from runtime_local_acceptance import exact,integer
from runtime_local_analysis import analyze
from runtime_local_comparison_review import review,compare_candidates,digest
from runtime_local_comparison import case_plan
from runtime_local_stability import review as review_stability

FIELDS=('engine','distribution','read_ratio','pipeline')
METRICS={'max_throughput_drop_pct':'ops_per_sec','max_p99_increase_pct':'p99_ms',
         'max_hwm_increase_pct':'hwm_bytes','max_allocation_increase_pct':'allocated_to_payload_ratio'}
ERRORS=(OSError,ValueError,KeyError,TypeError,IndexError,OverflowError,AttributeError)

def validate_policy(raw,expected_sha,baseline,candidate):
    digest(expected_sha)
    exact(hashlib.sha256(raw).hexdigest(),expected_sha,'policy digest')
    x=strict_report_json(raw)
    exact(set(x),{'schema','scope','policy_id','baseline_sha','candidate_sha',
                  'workload_sha','targets'},'policy fields')
    for k,v in dict(schema=1,scope='LOCAL_NATIVE_AB',baseline_sha=baseline,
                    candidate_sha=candidate,workload_sha=SHA).items():exact(x[k],v,k)
    require(type(x['policy_id']) is str and bool(x['policy_id'].strip()),'missing policy ID')
    require(type(x['targets']) is list,'invalid targets')
    expected=set(case_plan(0));seen=set()
    for t in x['targets']:
        exact(set(t),set(FIELDS)|set(METRICS),'target fields')
        require(type(t['pipeline']) is int and type(t['read_ratio']) is float,'invalid dimension type')
        key=tuple(t[k] for k in FIELDS)
        require(key in expected and key not in seen,'unexpected or duplicate target')
        seen.add(key)
        for k in METRICS:
            n=t[k]
            require(type(n) in (int,float) and math.isfinite(n) and 0<=n<=1000,'invalid threshold '+k)
    exact(seen,expected,'policy coverage')
    return x

def evaluate_policy(policy,ab):
    exact(policy['baseline_sha'],ab['baseline_sha'],'policy baseline')
    exact(policy['candidate_sha'],ab['candidate_sha'],'policy candidate')
    indexed={}
    for row in ab['results']:
        key=tuple(row[k] for k in FIELDS)
        require(key not in indexed,'duplicate result');indexed[key]=row
    exact(set(indexed),set(case_plan(0)),'A/B coverage')
    results=[]
    for t in policy['targets']:
        key=tuple(t[k] for k in FIELDS);row=indexed[key];checks={}
        for limit,metric in METRICS.items():
            n=row['metrics'][metric]['relative_change_percent']
            # A zero baseline cannot supply a meaningful percentage.
            if n is None:status='NOT_EVALUABLE'
            else:
                require(type(n) in (int,float) and math.isfinite(n),'invalid measured change')
                # Redis is an environmental control: penalize drift in either
                # direction. For RustCache, only the adverse direction counts.
                adverse=abs(n) if key[0]=='redis-aof-always' else (-n if metric=='ops_per_sec' else n)
                status='PASS' if adverse<=t[limit] else 'FAIL'
            checks[metric]=dict(change_percent=n,limit_percent=t[limit],status=status)
        states={v['status'] for v in checks.values()}
        results.append(dict(zip(FIELDS,key),checks=checks,
            status='FAIL' if 'FAIL' in states else 'NOT_EVALUABLE' if 'NOT_EVALUABLE' in states else 'PASS'))
    states={r['status'] for r in results}
    return dict(status='FAIL' if 'FAIL' in states else 'NOT_EVALUABLE' if 'NOT_EVALUABLE' in states else 'PASS_CONTENT',
        policy_id=policy['policy_id'],policy_authority='NOT_VERIFIED',results=results)

def consolidate(dataset=None,native=None,baseline=None,policy=None,policy_sha=None,confirm=False,stability=None):
    require_assertions()
    require((policy is None)==(policy_sha is None),'policy and external digest must be paired')
    require(baseline is None or native is not None,'baseline requires native result')
    require(policy is None or baseline is not None,'policy requires two distinct candidate results')
    gates={};data={}
    def gate(name,path,checker):
        if path is None:
            gates[name]={'status':'NOT_RUN'};return None
        try:
            value=checker(path)
            gates[name]={'status':'PASS_CONTENT','wrapper_sha256':value['wrapper_sha256']}
            data[name]=value
            return value
        except ERRORS as exc:
            gates[name]={'status':'FAIL','error':str(exc)};return None
    d=gate('dataset',dataset,analyze)
    n=gate('native',native,review)
    b=gate('baseline',baseline,review)
    soak=gate('stability',stability,review_stability)
    if soak is not None:gates['stability']['duration_seconds']=soak['metrics']['duration_seconds']
    if d is not None:
        achieved=[row['level'] for row in d['results']]
        # The local plan's first 10x profile is L2. This is a planning
        # milestone only, not a new release or official full-scale threshold.
        gates['dataset']['completed_profiles']=achieved
        # PASS_CONTENT only describes replayed raw rows. Make incomplete
        # requested coverage explicit for standalone report consumers.
        unexecuted=d['unexecuted_profiles']
        gates['dataset']['unexecuted_profiles']=unexecuted
        gates['dataset']['requested_profiles_status']=('BLOCKED_RESOURCE' if unexecuted else 'PASS_CONTENT')
        gates['dataset']['requested_profile_count']=len(achieved)+len(unexecuted)
        gates['dataset']['local_10x_milestone']='RECORDED_CONTENT' if 'L2' in achieved else 'NOT_REACHED'
        if not achieved:gates['dataset']['status']='NOT_RUN'
    ab=None
    if baseline is None:gates['candidate_ab']={'status':'NOT_RUN'}
    elif n is None or b is None:gates['candidate_ab']={'status':'BLOCKED_INPUT'}
    else:
        try:
            ab=compare_candidates(b,n,confirm);data['candidate_ab']=ab
            gates['candidate_ab']={'status':'PASS_CONTENT'}
        except ERRORS as exc:gates['candidate_ab']={'status':'FAIL','error':str(exc)}
    if policy is None:gates['performance_policy']={'status':'NOT_PROVIDED'}
    elif ab is None:gates['performance_policy']={'status':'BLOCKED_INPUT'}
    else:
        try:
            raw=read_report_bytes(policy)
            p=validate_policy(raw,policy_sha,ab['baseline_sha'],ab['candidate_sha'])
            result=evaluate_policy(p,ab)
            gates['performance_policy']={'status':result['status'],'policy_sha256':policy_sha,
                'policy_authority':'NOT_VERIFIED'}
            data['performance_policy']=result
        except ERRORS as exc:gates['performance_policy']={'status':'FAIL','error':str(exc)}
    # Never infer manual review/security approval or local hardware execution
    # from content submitted by the caller. Keep historical scopes separate.
    failed=any(g['status']=='FAIL' for g in gates.values())
    return dict(schema=1,scope='LOCAL_QUALITY_EVIDENCE_ONLY',release_authorized=False,
        local_acceptance_authorized=False,status='CONTENT_FAILURE' if failed else 'REVIEW_REQUIRED',
        frozen_dataset_candidate_sha=SHA,frozen_dataset_image_id=PHYSICAL_IMAGE,
        native_candidate_sha=n['candidate_sha'] if n is not None else None,
        gates=gates,evidence=data,
        external_gates={'exact_current_functional_ci':'NOT_CHECKED','security_approval':'PENDING',
            'independent_human_review':'PENDING','hardware_attestation':'NOT_VERIFIED',
            'local_stability':'NOT_VERIFIED','official_full_scale':'NOT_RUN','official_nvme':'NOT_RUN'},
        caveat='Dataset image and native build are different evidence subjects. Content validation, '
               'policy hash and operator confirmation do not prove trusted execution or reviewer authority.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('dataset','native','baseline','policy','stability'):p.add_argument('--'+k,type=pathlib.Path)
    p.add_argument('--policy-sha256');p.add_argument('--confirm-same-host',action='store_true')
    p.add_argument('--output',required=True,type=pathlib.Path)
    a=p.parse_args()
    result=consolidate(a.dataset,a.native,a.baseline,a.policy,a.policy_sha256,a.confirm_same_host,a.stability)
    with a.output.open('x') as f:json.dump(result,f,indent=2,allow_nan=False)
    return 2 if result['status']=='CONTENT_FAILURE' else 0

if __name__=='__main__':raise SystemExit(main())

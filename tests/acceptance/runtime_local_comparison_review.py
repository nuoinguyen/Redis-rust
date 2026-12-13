"""Independent content replay of native comparison reports and candidate A/B.

Does not launch processes, prove hardware identity, or approve performance.
Input is local untrusted report data, not an authenticated execution record.
"""
import argparse,json,math,pathlib,re
from runtime_prune_full_scale import SHA,require,require_assertions,report_snapshot
from runtime_local_acceptance import exact,integer
from runtime_local_analysis import same_value,safe_read
from runtime_local_comparison import (ENGINES,CLIENTS,KEYS,SIZE,OPS,case_plan,
                                      verify_case,summarize)

def digest(value,length=64):
    require(type(value) is str and re.fullmatch('[0-9a-f]{'+str(length)+'}',value) is not None,
            'invalid digest')
    return value

def review(root,include_diagnostics=False):
    require_assertions()
    require(root.is_dir() and not root.is_symlink(),'invalid result root')
    w,wrapper_hash=safe_read(root,['local-native-comparison.json'])
    for k,v in dict(schema=2,scope='LOCAL_NATIVE_COMPARISON_ONLY',workload_sha=SHA,
        complete=True,release_authorized=False,resource_cleanup='PASS',
        performance_policy='NOT_EVALUATED',native_nvme='NOT_RUN',memory_cap='NOT_ENFORCED',
        image_identity='NOT_APPLICABLE_NATIVE_BUILD',clients=CLIENTS,keys=KEYS,
        value_bytes=SIZE,operations_per_case=OPS).items():exact(w[k],v,k)
    require(not any(k in w for k in ('error','cleanup_error','cleanup_errors')),'runner error')
    candidate=digest(w['candidate_sha'],40)
    binary=digest(w['binary_sha256']);redis=digest(w['redis_sha256']);lock=digest(w['lock_sha256'])
    require(binary!=redis,'engine identity collision')
    for k in ('redis_version','rustc_version','cargo_version','durability'):
        require(type(w[k]) is str and bool(w[k].strip()),'missing '+k)
    h=w['host'];cpus=integer(h['cpus'],'CPU count',4)
    integer(h['available_memory_bytes'],'memory',4*1024**3)
    integer(h['data_device'],'data device')
    for k in ('kernel','architecture'):
        require(type(h[k]) is str and bool(h[k]),'missing host field '+k)
    affinity=h['cpu_affinity']
    require(type(affinity) is list and len(affinity)==cpus and
        all(type(v) is int and v>=0 for v in affinity) and sorted(set(affinity))==affinity,
        'invalid CPU affinity')
    count=integer(w['requested_repeats'],'requested repeats',1)
    require(count<=3 and type(w['repeats']) is list and len(w['repeats'])==count,'incomplete repeats')
    repeats=[];hashes=[]
    for i,rows in enumerate(w['repeats']):
        cases=case_plan(i)
        require(type(rows) is list and len(rows)==len(cases),'incomplete matrix')
        checked=[]
        for j,case in enumerate(cases):
            raw,sha=safe_read(root,[f'r{i+1}-c{j+1}.json'])
            expected=rows[j]
            exact(expected['raw_sha256'],sha,'case raw digest')
            same_value(expected,dict(raw,raw_sha256=sha),'case wrapper')
            verify_case(raw,case,binary,redis)
            checked.append(raw);hashes.append(sha)
        repeats.append(checked)
    summary=summarize(repeats)
    same_value(w['summary'],summary,'recomputed summary')
    # Available memory fluctuates and is reported, not silently equated with capacity.
    environment={k:h[k] for k in ('cpus','kernel','architecture','data_device','cpu_affinity')}
    environment.update(redis_sha256=redis,redis_version=w['redis_version'],
        rustc_version=w['rustc_version'],cargo_version=w['cargo_version'],durability=w['durability'])
    result=dict(scope='LOCAL_NATIVE_COMPARISON_CONTENT_ONLY',status='RAW_CONTENT_VALIDATED',
        release_authorized=False,hardware_attestation='NOT_VERIFIED',provenance='NOT_ATTESTED',
        performance_policy='NOT_EVALUATED',wrapper_sha256=wrapper_hash,
        candidate_sha=candidate,workload_sha=SHA,binary_sha256=binary,lock_sha256=lock,
        requested_repeats=count,case_raw_sha256=hashes,environment=environment,
        observed_available_memory_bytes=h['available_memory_bytes'],summary=summary)
    if include_diagnostics:
        from runtime_local_diagnostics import diagnose
        result['diagnostics']=diagnose(repeats)
    return result

def compare_candidates(a,b,confirmed_same_host):
    require(confirmed_same_host,'explicit same host and workload conditions confirmation required')
    require(a['candidate_sha']!=b['candidate_sha'],'candidate SHA unchanged; not code A/B')
    require(a['binary_sha256']!=b['binary_sha256'],'identical executable; not code A/B')
    require(a['wrapper_sha256']!=b['wrapper_sha256'],'same report')
    require(not set(a['case_raw_sha256'])&set(b['case_raw_sha256']),'reused raw case evidence')
    same_value(a['environment'],b['environment'],'recorded environment')
    exact(a['requested_repeats'],b['requested_repeats'],'repeat count')
    results=[]
    for old,new in zip(a['summary'],b['summary']):
        for k in ('engine','distribution','read_ratio','pipeline','repeats'):exact(old[k],new[k],k)
        item={k:old[k] for k in ('engine','distribution','read_ratio','pipeline')}
        item['metrics']={}
        for k in ('ops_per_sec','p99_ms','hwm_bytes','allocated_to_payload_ratio'):
            x=old[k]['median'];y=new[k]['median']
            change=None if x==0 else (y/x-1)*100
            require(change is None or math.isfinite(change),'invalid relative change')
            # Overlap is descriptive only, not statistical significance.
            overlap=old[k]['min']<=new[k]['max'] and new[k]['min']<=old[k]['max']
            item['metrics'][k]=dict(baseline=old[k],candidate=new[k],relative_change_percent=change,
                                   observed_ranges_overlap=overlap)
        results.append(item)
    return dict(scope='CANDIDATE_AB_OBSERVATION_ONLY',release_authorized=False,
        performance_policy='NOT_EVALUATED',hardware_attestation='NOT_VERIFIED',
        baseline_sha=a['candidate_sha'],candidate_sha=b['candidate_sha'],
        baseline_wrapper_sha256=a['wrapper_sha256'],candidate_wrapper_sha256=b['wrapper_sha256'],
        lockfile_changed=a['lock_sha256']!=b['lock_sha256'],results=results,
        caveat='Operator confirmed comparable host conditions; metadata is not hardware attestation. '
               'Redis rows are a control for environment drift. No causal speedup, regression gate or statistical significance claimed.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result',type=pathlib.Path,required=True)
    p.add_argument('--baseline',type=pathlib.Path)
    p.add_argument('--confirm-same-host',action='store_true')
    p.add_argument('--output',type=pathlib.Path,required=True)
    p.add_argument('--diagnostics',action='store_true',help='derive descriptive bottleneck observations from validated raw cases')
    a=p.parse_args()
    result=review(a.result,include_diagnostics=a.diagnostics)
    if a.baseline is not None:
        result['candidate_comparison']=compare_candidates(review(a.baseline),result,a.confirm_same_host)
    with a.output.open('x') as f:json.dump(result,f,indent=2,allow_nan=False)

if __name__=='__main__':main()

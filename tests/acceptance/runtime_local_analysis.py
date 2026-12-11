"""Reconstruct local benchmark metrics from raw evidence, never from claimed totals.

Content review only. No Docker, new workload, provenance attestation, approved
performance policy, or production authorization. Same-image repeats are not
before/after code optimization experiments.
"""
import argparse,json,math,pathlib
from runtime_prune_full_scale import (SHA,PHYSICAL_IMAGE,EXPERIMENT_SHA,EXPERIMENT_RUN,
    report_snapshot,require_assertions,require,resource_delta,validate_resource_cleanup)
from runtime_local_acceptance import PROFILES,MIB,profile,exact,integer,validate_raw
from runtime_local_guard import validate_host_guard

def finite(value,name):
    require(type(value) in (int,float) and math.isfinite(value) and value>=0,'invalid '+name)
    return value

def metrics(x,level,tolerance):
    validated=validate_raw(x,level,tolerance)
    p=profile(level)
    samples=[x[k] for k in ('initial','before_restart','restart_initial','after_restart')]
    samples.extend(r['memory'] for k in ('write_checkpoints','read_checkpoints') for r in x[k])
    peak=max(r['peak_bytes'] for r in samples)
    logical=x['logical_bytes']
    allocated=x['disk_after_restart']['allocated_file_bytes']
    apparent=x['disk_after_restart']['file_length_bytes']
    row=dict(level=level,profile=p,records=validated['records'],
        dataset_to_memory_ratio=p['dataset_mib']/p['memory_mib'],
        peak_bytes=peak,peak_to_cap_ratio=peak/(p['memory_mib']*MIB),
        logical_bytes=logical,allocated_file_bytes=allocated,
        apparent_file_bytes=apparent,allocated_to_logical_ratio=allocated/logical,
        apparent_to_logical_ratio=apparent/logical,
        write_seconds=x['write_seconds'],verify_seconds=x['verify_seconds'],
        write_records_per_second=validated['write_records_per_second'],
        read_records_per_second=validated['read_records_per_second'],
        write_latency=dict(x['write_latency']),read_latency=dict(x['read_latency']))
    # A record contains exactly 1 MiB of payload; this is useful throughput,
    # not total disk IO, wire bytes, or a mixed-workload ops/s measurement.
    row['write_payload_mib_per_second']=row['write_records_per_second']
    row['read_payload_mib_per_second']=row['read_records_per_second']
    for key in ('write_records_per_second','read_records_per_second',
                'allocated_to_logical_ratio','apparent_to_logical_ratio','peak_to_cap_ratio'):
        finite(row[key],key)
    observations=[]
    if peak>p['memory_mib']*MIB:
        observations.append('PEAK_ABOVE_CAP_WITHIN_EXPLICIT_TOLERANCE')
    elif row['peak_to_cap_ratio']>=.9:
        observations.append('PEAK_AT_LEAST_90_PERCENT_OF_CAP')
    if allocated>logical:
        observations.append('ALLOCATED_BYTES_EXCEED_LOGICAL_CHARGE')
    row['observations']=observations
    return row

def safe_read(root,parts):
    p=root
    for name in parts:
        p=p/name
        require(not p.is_symlink(),'symlink evidence component')
    return report_snapshot(p)

def same_value(actual,expected,name):
    # Avoid bool == int and ambiguous nested numeric comparisons.
    require(type(actual) is type(expected),'type mismatch: '+name)
    if isinstance(expected,dict):
        require(actual.keys()==expected.keys(),'keys mismatch: '+name)
        for k,v in expected.items():same_value(actual[k],v,name+'.'+k)
    elif isinstance(expected,list):
        require(len(actual)==len(expected),'length mismatch: '+name)
        for i,v in enumerate(expected):same_value(actual[i],v,name+'.'+str(i))
    else:require(actual==expected,'mismatch: '+name)

def analyze(root):
    require_assertions()
    require(root.is_dir() and not root.is_symlink(),'invalid result root')
    wrapper,wrapper_hash=safe_read(root,['local-acceptance.json'])
    for k,v in {'scope':'LOCAL_DEVELOPMENT_ONLY','release_authorized':False,
                'candidate_sha':SHA,'experiment_source_sha':EXPERIMENT_SHA,
                'experiment_run_id':EXPERIMENT_RUN,'image_id':PHYSICAL_IMAGE,
                'evidence_verification':'PASS','resource_cleanup':'PASS'}.items():
        exact(wrapper[k],v,k)
    require(wrapper['provenance_verification'] in ('LIVE_GITHUB_PASS','LIVE_GITHUB_PINNED_RETAINED_PASS'),
            'missing recorded live provenance')
    require(wrapper['status'] in ('PASS_REQUESTED_PROFILES','PARTIAL_OR_BLOCKED'),
            'failed or unfinished run not eligible for trend analysis')
    require(not any(k in wrapper for k in ('error','cleanup_error','resource_cleanup_error')),
            'wrapper contains errors')
    tolerance=integer(wrapper['peak_tolerance_mib'],'peak tolerance')
    require(tolerance<=4,'invalid tolerance')
    before=wrapper['docker_resources_before'];after=wrapper['docker_resources_after']
    validate_resource_cleanup(before,after,resource_delta(before,after))
    rows=wrapper['profiles']
    require(type(rows) is list and 1<=len(rows)<=len(PROFILES),'invalid profile count')
    exact([r['level'] for r in rows],list(PROFILES)[:len(rows)],'profile order')
    states=[r['status'] for r in rows]
    if wrapper['status']=='PASS_REQUESTED_PROFILES':
        exact(states,['PASS']*len(rows),'profile statuses')
    else:
        require('SKIPPED_RESOURCE' in states,'partial run missing resource skip')
        i=states.index('SKIPPED_RESOURCE')
        exact(states,['PASS']*i+['SKIPPED_RESOURCE']+['NOT_RUN']*(len(rows)-i-1),'partial states')
    platform=wrapper['platform'];docker=wrapper['initial_preflight']['docker']
    require(type(platform) is dict and type(docker) is dict,'missing environment')
    for k in ('host','daemon','image'):
        require(type(platform[k]) is str and bool(platform[k]),'invalid platform field')
    exact(platform['architecture_mismatch'],platform['daemon']!=platform['image'],'architecture mismatch')
    exact(platform['native_performance_claim'],False,'native performance claim')
    for k in ('NCPU','MemTotal'):integer(docker[k],k,1)
    environment={'platform':platform,'docker':docker,'peak_tolerance_mib':tolerance}
    reserve=wrapper.get('host_guard_reserve_bytes')
    if 'host_guard_reserve_bytes' in wrapper:
        integer(reserve,'host guard reserve',20*1024**3)
        require(reserve<=1024*1024**3,'invalid host guard reserve')
    results=[]
    for r in rows:
        if r['status']!='PASS':continue
        level=r['level'];raw,digest=safe_read(root,[level,'dataset.raw.json'])
        reported=r['result']
        exact(reported['raw_sha256'],digest,'raw digest')
        exact(reported['resource_cleanup'],'PASS','case cleanup')
        case_after=reported['docker_resources_after']
        validate_resource_cleanup(before,case_after,resource_delta(before,case_after))
        validated=validate_raw(raw,level,tolerance)
        for k,v in validated.items():
            if k=='resource_cleanup':continue
            same_value(reported[k],v,k)
        row=metrics(raw,level,tolerance)
        for k in ('peak_bytes','allocated_file_bytes','logical_bytes'):
            exact(reported[k],row[k],k)
        if reserve is not None or 'host_space_guard' in reported:
            require('host_space_guard' in reported,'missing host guard observation')
            row['host_space_guard']=validate_host_guard(reported['host_space_guard'],reserve)
        else:row['host_space_guard']={'status':'NOT_RECORDED'}
        row['raw_sha256']=digest;results.append(row)
    trends=[]
    for left,right in zip(results,results[1:]):
        a=left['profile'];b=right['profile']
        fixed=('memory_mib','clients','page_cache_mib','hot_cache_mib')
        changes=[k for k in fixed if a[k]!=b[k]]
        trends.append(dict(from_level=left['level'],to_level=right['level'],
            changed_configuration=changes,
            scope='MIXED_PROFILE_OBSERVATION' if changes else 'FIXED_CAP_DATASET_TREND',
            metrics=delta(left,right)))
    return dict(scope='LOCAL_DEVELOPMENT_ONLY',release_authorized=False,
        status='RAW_CONTENT_ANALYZED',source_run_status=wrapper['status'],
        wrapper_sha256=wrapper_hash,candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
        provenance='RECORDED_NOT_RECHECKED',hardware_attestation='NOT_VERIFIED',
        performance_policy='NOT_EVALUATED',environment=environment,
        host_guard_reserve_bytes=reserve,
        results=results,trends=trends,
        unexecuted_profiles=[{'level':r['level'],'status':r['status']} for r in rows if r['status']!='PASS'],
        caveats=['Observations are diagnostic, not approved thresholds or causal bottleneck findings.',
                 'Allocation is not NAND write amplification; peak cgroup memory is not process RSS.',
                 'Timing includes workload overhead and is not an NVMe or Redis comparison.'])

def delta(a,b):
    pairs={k:(a[k],b[k]) for k in ('write_records_per_second','read_records_per_second',
        'peak_to_cap_ratio','allocated_to_logical_ratio')}
    for phase in ('write','read'):
        pairs[phase+'_p99_ms']=(a[phase+'_latency']['p99_ms'],b[phase+'_latency']['p99_ms'])
    result={}
    for k,(old,new) in pairs.items():
        change=None if old==0 else (new/old-1)*100
        if change is not None:require(math.isfinite(change),'nonfinite relative change')
        result[k]={'baseline':old,'observed':new,'relative_change_percent':change}
    return result

def compare_repeat(first,second):
    require(first['wrapper_sha256']!=second['wrapper_sha256'],'same report is not an independent repeat')
    same_value(first['environment'],second['environment'],'recorded environment')
    a={r['level']:r for r in first['results']};b={r['level']:r for r in second['results']}
    shared=[k for k in PROFILES if k in a and k in b]
    require(bool(shared),'no common completed profiles')
    for k in shared:
        require(a[k]['raw_sha256']!=b[k]['raw_sha256'],'identical raw report is not independent evidence')
        same_value(a[k]['profile'],b[k]['profile'],'profile')
    return dict(scope='SAME_IMAGE_REPEAT_OBSERVATION',hardware_attestation='NOT_VERIFIED',
        performance_policy='NOT_EVALUATED',baseline_sha256=first['wrapper_sha256'],
        observed_sha256=second['wrapper_sha256'],
        results=[{'level':k,'metrics':delta(a[k],b[k])} for k in shared],
        unmatched_baseline=[k for k in a if k not in b],unmatched_observed=[k for k in b if k not in a],
        caveat='Recorded environment equality does not prove same hardware, background load or filesystem. Not a code-change speedup claim.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result',type=pathlib.Path,required=True)
    p.add_argument('--reference',type=pathlib.Path,help='optional separate repeat of the same frozen image')
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    result=analyze(a.result)
    if a.reference is not None:result['repeat_comparison']=compare_repeat(analyze(a.reference),result)
    with a.output.open('x') as f:json.dump(result,f,indent=2,allow_nan=False)

if __name__=='__main__':main()

"""Consolidate trusted exact-candidate evidence; never approve or merge a release.

Missing evidence is NOT_RUN, malformed evidence FAIL, unapproved policy
PENDING. Hashes check content consistency, not independent provenance.
"""
import argparse, hashlib, json, math, pathlib, random, re
from evidence import equal, require, latency, matrix, validate_soak, MIB
from storage_evidence import analyze, integer, number, ratio
from full_scale import validate_report

ENGINES=('redis-aof-always','rustcache-disk','rustcache-hybrid')
PROFILES=(('hot80',.95),('uniform',.50))
PIPELINES=(1,16)
CLIENTS=8
KEYS=16384
SIZE=65536
OPS=32768
ERRORS=('commit_errors','request_admission_rejections','response_timeouts')
CLASSES=('read','write','hot_read','other_read')
def read_json(path):
    return json.loads(path.read_bytes())
def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def digest(value,label):
    require(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None,label)
def expected_counts(dist,read_ratio):
    counts=dict.fromkeys(CLASSES,0)
    per=KEYS//CLIENTS;hot=max(1,per//32)
    for w in range(CLIENTS):
        rng=random.Random(973+w)
        for _ in range(OPS//CLIENTS):
            k=(rng.randrange(hot) if rng.random()<.8 else rng.randrange(hot,per)) if dist=='hot80' else rng.randrange(per)
            if rng.random()<read_ratio:
                counts['read']+=1
                counts['hot_read' if k<hot else 'other_read']+=1
            else:counts['write']+=1
    return counts
def validate_nvme(x,sha):
    for k,v in {'candidate_sha':sha,'complete':True,'clients':CLIENTS,'keys':KEYS,
                'value_bytes':SIZE,'operations_per_case':OPS}.items():equal(x[k],v,k)
    require('error' not in x and 'cleanup_error' not in x,'NVMe runner failure')
    digest(x['binary_sha256'],'candidate binary digest')
    host=x['host'];digest(host['redis_sha256'],'Redis binary digest')
    integer(host['cpus_available'],'CPU count',8);integer(host['memory_bytes'],'RAM',30*1024*MIB)
    integer(host['clock_ticks_per_second'],'clock ticks',1)
    for k in ('redis_version','rustc','kernel'):require(isinstance(host[k],str) and bool(host[k]),k)
    storage=x['storage'];equal(storage['transport'],'pcie','transport')
    require(re.fullmatch(r'nvme[0-9]+n[0-9]+',storage['namespace']) is not None,'namespace')
    mount=storage['mount'];require(mount['fstype'] in ('ext4','xfs'),'filesystem')
    require(re.fullmatch(r'[0-9]+:[0-9]+',mount['maj:min']) is not None,'device mapping')
    rows=x['cases']
    matrix(rows,['engine','distribution','read_ratio','pipeline'],
           {(e,d,r,p) for e in ENGINES for d,r in PROFILES for p in PIPELINES})
    counts_by_profile={(d,r):expected_counts(d,r) for d,r in PROFILES}
    for row in rows:
        equal(row['operations'],OPS,'operations')
        equal(row['verified_records'],KEYS,'verified records')
        equal(row['recovered_records'],KEYS,'recovered records')
        equal(row['errors'],0,'errors')
        sec=number(row['seconds'],'duration');require(sec>0,'zero duration')
        ratio(row['ops_per_sec'],OPS/sec,'throughput')
        latency(row['latency'],OPS)
        counts=counts_by_profile[row['distribution'],row['read_ratio']]
        for key,count in counts.items():
            sample=row['latency_by_type'][key]
            if count:latency(sample,count)
            else:equal(sample,None,'empty latency class')
        integer(row['allocated_file_bytes'],'allocated bytes',1)
        for phase in ('process_before','process_after'):
            p=row[phase]
            for k in ('rss_bytes','hwm_bytes','read_bytes','write_bytes','cpu_ticks'):integer(p[k],k)
            require(0<p['rss_bytes']<=p['hwm_bytes'],'invalid RSS/HWM')
        for k in ('read_bytes','write_bytes','cpu_ticks'):
            equal(row['process_delta'][k],row['process_after'][k]-row['process_before'][k],k)
            integer(row['process_delta'][k],k)
        t=row['telemetry_delta']
        if row['engine']==ENGINES[0]:equal(t,{},'Redis telemetry')
        else:
            for k in ERRORS:equal(t[k],0,k)
            equal(integer(t['l1_hits'],'hits')+integer(t['l1_misses'],'misses'),counts['read'],'read accounting')
            equal(t['commit_attempts'],counts['write'],'write commit accounting')
    return rows

def evaluate_policy(policy,rows,sha):
    # Explicit per-case targets; do not substitute hot-key latency for L1 hit
    # latency, or other-key latency for physical SSD latency.
    equal(policy['candidate_sha'],sha,'policy candidate')
    equal(policy['schema'],1,'policy schema')
    require(isinstance(policy['policy_id'],str) and bool(policy['policy_id'].strip()),'policy ID')
    targets=policy['targets']
    matrix(targets,['engine','distribution','read_ratio','pipeline'],
           {(e,d,r,p) for e in ENGINES for d,r in PROFILES for p in PIPELINES})
    comparisons=[]
    for target in targets:
        row=next(r for r in rows if all(r[k]==target[k] for k in ('engine','distribution','read_ratio','pipeline')))
        minimum=number(target['min_ops_per_sec'],'minimum throughput')
        maximum=number(target['max_p99_ms'],'maximum P99')
        require(minimum>0 and maximum>0,'positive performance targets required')
        passed=row['ops_per_sec']>=minimum and row['latency']['p99_ms']<=maximum
        comparisons.append({k:row[k] for k in ('engine','distribution','read_ratio','pipeline')}|
                           {'ops_per_sec':row['ops_per_sec'],'p99_ms':row['latency']['p99_ms'],
                            'min_ops_per_sec':minimum,'max_p99_ms':maximum,'pass':passed})
    return comparisons

def full_scale_evidence(root,sha,tolerance):
    path=root/'dataset-stress-results.json'
    # Parse, validate and report digests from the same byte snapshots.
    wrapper_bytes=(root/'full-scale-acceptance.json').read_bytes()
    wrapper=json.loads(wrapper_bytes)
    equal(wrapper['candidate_sha'],sha,'full-scale wrapper SHA');equal(wrapper['complete'],True,'full-scale completeness')
    require('error' not in wrapper and 'cleanup_errors' not in wrapper,'full-scale runner failure')
    require(re.fullmatch('sha256:[0-9a-f]{64}',wrapper['image_id']) is not None,'image ID')
    dataset_bytes=path.read_bytes()
    dataset_hash=hashlib.sha256(dataset_bytes).hexdigest()
    equal(wrapper['dataset_sha256'],dataset_hash,'dataset artifact hash')
    result=validate_report(json.loads(dataset_bytes),sha,tolerance)
    equal(wrapper['dataset_evidence'],result,'wrapper dataset result')
    return {'dataset':result,'report_sha256':dataset_hash,'wrapper_sha256':hashlib.sha256(wrapper_bytes).hexdigest()}

def consolidate(sha,development,soak,full_scale,nvme,policy,tolerance):
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
    require(type(tolerance) is int and 0<=tolerance<=4*MIB and tolerance%MIB==0,'invalid explicit peak tolerance')
    gates={}
    report={'candidate_sha':sha,'scope':'trusted artifact content checks; CI provenance and approval remain external',
            'gates':gates,'manual_approval':'PENDING','release_authorized':False}
    def gate(name,paths,check):
        if any(not p.is_file() for p in paths):
            gates[name]={'status':'NOT_RUN','missing':[str(p) for p in paths if not p.is_file()]}
            return None
        try:
            result=check()
            gates[name]={'status':'PASS','evidence':result}
            return result
        except (OSError,ValueError,TypeError,KeyError,IndexError,OverflowError,StopIteration,AttributeError) as exc:
            gates[name]={'status':'FAIL','error':str(exc)}
            return None
    gate('development_storage',[development/'acceptance-evidence.json'],lambda:analyze(development,sha))
    gate('candidate_soak',[soak],lambda:validate_soak(soak,sha))
    gate('dataset_20gib',[full_scale/'dataset-stress-results.json',full_scale/'full-scale-acceptance.json'],
         lambda:full_scale_evidence(full_scale,sha,tolerance))
    def nvme_snapshot():
        data=nvme.read_bytes()
        rows=validate_nvme(json.loads(data),sha)
        return rows,hashlib.sha256(data).hexdigest()
    checked_nvme=gate('nvme_content',[nvme],nvme_snapshot)
    rows=None
    if checked_nvme is not None:
        rows,nvme_hash=checked_nvme
        gates['nvme_content']['evidence']=rows
        gates['nvme_content']['report_sha256']=nvme_hash
    if policy is None:
        gates['performance_targets']={'status':'PENDING','reason':'no externally agreed target policy supplied'}
    elif rows is None:
        gates['performance_targets']={'status':'BLOCKED','reason':'NVMe content gate not passed'}
    else:
        def policy_snapshot():
            data=policy.read_bytes()
            result=evaluate_policy(json.loads(data),rows,sha)
            return result,hashlib.sha256(data).hexdigest()
        checked=gate('performance_targets',[policy],policy_snapshot)
        if checked is not None:
            result,policy_hash=checked
            gates['performance_targets']['evidence']=result
            gates['performance_targets']['policy_sha256']=policy_hash
            gates['performance_targets']['nvme_sha256']=nvme_hash
            if not all(r['pass'] for r in result):gates['performance_targets']['status']='FAIL'
    # Storage allocation remains a separate decision: no invented threshold.
    report['storage_amplification_resolution']='PENDING_EXTERNAL_REVIEW'
    report['dependency_advisory_review']='NOT_EVALUATED'
    report['workflow_provenance']='NOT_EVALUATED'
    report['technical_evidence_complete']=all(g['status']=='PASS' for g in gates.values())
    return report
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True)
    p.add_argument('--development',required=True,type=pathlib.Path)
    p.add_argument('--soak',required=True,type=pathlib.Path)
    p.add_argument('--full-scale',required=True,type=pathlib.Path)
    p.add_argument('--nvme',required=True,type=pathlib.Path)
    p.add_argument('--policy',type=pathlib.Path,help='externally agreed per-case targets; not approval')
    p.add_argument('--peak-tolerance-mib',type=int,default=0)
    p.add_argument('--output',required=True,type=pathlib.Path)
    a=p.parse_args()
    report=consolidate(a.sha,a.development,a.soak,a.full_scale,a.nvme,a.policy,a.peak_tolerance_mib*MIB)
    with a.output.open('x') as out:json.dump(report,out,indent=2,allow_nan=False);out.write('\n')
    print(json.dumps(report,indent=2,allow_nan=False))
    return 0 if report['technical_evidence_complete'] else 1
if __name__=='__main__':raise SystemExit(main())

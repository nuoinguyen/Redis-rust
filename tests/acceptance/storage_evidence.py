"""Validate and derive storage-space metrics from trusted exact-SHA artifacts.

Space allocation is not flash write amplification. Never impose an unapproved
performance threshold or approve a release from these observations.
"""
import argparse, hashlib, json, math, pathlib, re
from evidence import equal, require, validate_churn, validate_dataset, CHECKS, MIB
PHASES=('initial','identical_overwrites','changed_overwrites','delete_half','refill')

def integer(value,label,minimum=0):
    require(type(value) is int and value>=minimum,label)
    return value

def number(value,label):
    require(type(value) in (int,float) and math.isfinite(value) and value>=0,label)
    return value

def ratio(actual,expected,label):
    require(math.isclose(number(actual,label),expected,rel_tol=1e-9,abs_tol=1e-12),label)

def space(row,logical):
    allocated=integer(row['allocated_file_bytes'],'allocated bytes')
    length=integer(row['file_length_bytes'],'apparent bytes')
    require(length>=logical,'file length below logical bytes')
    # Filesystem allocation can exceed apparent length; do not impose
    # allocated <= length as a universal filesystem invariant.
    return {'logical_bytes':logical,'allocated_bytes':allocated,'apparent_bytes':length,
            'allocated_per_logical':allocated/logical if logical else None,
            'apparent_per_logical':length/logical if logical else None}

def analyze_churn(x):
    validate_churn(x)
    cases=[]
    for case in x['cases']:
        size=case['payload_bytes'];equal(case['records'],16,'churn record count')
        phases=case['phases'];equal([r['phase'] for r in phases],list(PHASES),'phase coverage')
        all_bytes=16*(size+8)+sum(len(f'key:{i}') for i in range(16))+25
        half_bytes=8*(size+8)+sum(len(f'key:{i}') for i in range(1,16,2))+25
        metrics=[]
        for row,logical,commits in zip(phases,[all_bytes]*3+[half_bytes,all_bytes],[17,65,113,114,122]):
            equal(row['logical_bytes'],logical,'churn logical bytes')
            equal(row['commit_attempts'],commits,'churn commit attempts')
            number(row['seconds'],'phase duration')
            metrics.append({'phase':row['phase'],**space(row,logical)})
        a=[r['allocated_bytes'] for r in metrics]
        before=integer(case['compaction_allocated_before_bytes'],'compaction before',1)
        after=integer(case['compaction_allocated_after_bytes'],'compaction after',1)
        cases.append({'payload_bytes':size,'phases':metrics,
                      'identical_delta_bytes':a[1]-a[0],'changed_delta_bytes':a[2]-a[1],
                      'delete_delta_bytes':a[3]-a[2],'refill_delta_bytes':a[4]-a[3],
                      'compaction_allocated_before_bytes':before,'compaction_allocated_after_bytes':after,
                      'compaction_reclaimed_bytes':before-after,
                      'compaction_apparent_delta_bytes':integer(case['compaction_file_after_bytes'],'after length')-integer(case['compaction_file_before_bytes'],'before length')})
    boundaries=[]
    for row in x['boundary_cases']:
        size=row['payload_bytes'];key=row['key_bytes']
        equal(row['records'],4,'boundary records');equal(row['encoded_value_bytes'],size+8,'encoded value length')
        logical=4*(key+size+8)
        equal(row['before']['logical_bytes'],0,'empty logical bytes')
        equal(row['after']['logical_bytes'],logical,'boundary logical bytes')
        before=space(row['before'],0);after=space(row['after'],logical)
        delta=after['allocated_bytes']-before['allocated_bytes']
        require(delta>=0,'negative populated allocation delta')
        equal(row['allocated_delta_bytes'],delta,'allocation delta')
        ratio(row['allocated_delta_per_logical_byte'],delta/logical,'allocation delta ratio')
        boundaries.append({'payload_bytes':size,'key_bytes':key,'allocated_delta_bytes':delta,'allocated_delta_per_logical':delta/logical})
    return {'churn_cases':cases,'boundary_cases':boundaries}

def analyze_dataset(x):
    validate_dataset(x)
    logical=x['logical_bytes']
    initial=space(x['disk_initial'],0)
    write=space(x['disk_after_write'],logical);restart=space(x['disk_after_restart'],logical)
    ratio(x['disk_after_write']['allocated_to_logical_ratio'],write['allocated_per_logical'],'dataset allocated ratio')
    ratio(x['disk_after_write']['file_length_to_logical_ratio'],write['apparent_per_logical'],'dataset apparent ratio')
    return {'initial':initial,'after_write':write,'after_restart':restart,
            'restart_allocated_delta_bytes':restart['allocated_bytes']-write['allocated_bytes']}

def analyze(root,sha):
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
    manifest=json.loads((root/'acceptance-evidence.json').read_bytes())
    equal(manifest['sha'],sha,'development manifest SHA');equal(manifest['complete'],True,'development completeness')
    rows=manifest['artifacts'];names=[row['name'] for row in rows]
    equal(sorted(names),sorted(name for name,_,_ in CHECKS),'manifest artifact coverage')
    hashes={}
    storage={}
    # Recheck every manifest hash, not just the two storage files. A valid
    # manifest is not a signature; caller must obtain trusted CI artifacts.
    for name,field,check in CHECKS:
        row=next(r for r in rows if r['name']==name)
        equal(row['status'],'PASS','artifact status')
        raw=(root/name).read_bytes();digest=hashlib.sha256(raw).hexdigest()
        equal(row['sha256'],digest,'artifact digest')
        x=json.loads(raw)
        equal(x[field],sha,'artifact SHA');equal(x['complete'],True,'artifact completeness')
        require('error' not in x,'artifact reports error')
        check(x);hashes[name]=digest
        if name=='storage-churn-results.json':storage.update(analyze_churn(x))
        if name=='dataset-stress-results.json':storage['dataset']=analyze_dataset(x)
    return {'candidate_sha':sha,'complete':True,'artifact_hashes':hashes,'storage':storage,
            'scope':'observed space allocation; not flash writes or proof of allocator causality',
            'allocation_optimization':'NOT_EVALUATED','hardware_acceptance':'NOT_EVALUATED','manual_approval':'PENDING'}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=pathlib.Path,default=pathlib.Path('.'))
    p.add_argument('--sha',required=True)
    p.add_argument('--output',type=pathlib.Path,default=pathlib.Path('storage-acceptance.json'))
    a=p.parse_args()
    try:report=analyze(a.root,a.sha)
    except (OSError,ValueError,TypeError,KeyError,IndexError,OverflowError,StopIteration) as e:
        report={'candidate_sha':a.sha,'complete':False,'error':str(e)}
    a.output.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
    print(json.dumps(report,indent=2,allow_nan=False))
    return 0 if report['complete'] else 1
if __name__=='__main__':raise SystemExit(main())

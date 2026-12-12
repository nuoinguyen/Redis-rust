"""Independent experimental V2 content gate. Never grants release authority."""
import argparse, datetime, hashlib, json, math, pathlib, random, re, tempfile
import dependency_audit as rustsec
import image_audit as trivy
from evidence import require,equal,latency,accounting,matrix,validate_dataset,validate_ack,validate_mixed,MIB
from release_gate import digest,validate_nvme,expected_counts,read_json,sha256,CLIENTS,KEYS,SIZE,OPS
from storage_evidence import integer,number,ratio
from full_scale import validate_report
from nvme_matrix import ENGINES,V2_ENGINES,PROFILES,PIPELINES,tuning_cases

ACCEPTANCE=('migration','format_guard','startup_format_guard','private_file','compaction_reopen',
            'differential_disk','differential_hybrid','group_commit','eviction_policies','memory_pressure')
def identity(x,sha,field='sha'):
    equal(x[field],sha,'candidate SHA')
    equal(x['complete'],True,'complete')
    require(not any(k in x for k in ('error','cleanup_error','cleanup_errors')),'runner error')
def load(path,sha,field='sha'):
    x=read_json(path);identity(x,sha,field);return x
def counts(clients,keys,ops,dist,read_ratio):
    result=dict.fromkeys(('read','write','hot_read','other_read'),0)
    per=keys//clients;hot=max(1,per//32)
    for w in range(clients):
        rng=random.Random(973+w)
        for _ in range(ops//clients):
            k=(rng.randrange(hot) if rng.random()<.8 else rng.randrange(hot,per)) if dist=='hot80' else rng.randrange(per)
            if rng.random()<read_ratio:
                result['read']+=1;result['hot_read' if k<hot else 'other_read']+=1
            else:result['write']+=1
    return result
def row_check(row,clients,keys,size,ops,chunk=60,page=64):
    for k,v in {'clients':clients,'keys':keys,'value_bytes':size,'operations':ops,
                'verified_records':keys,'recovered_records':keys,'errors':0,
                'logical_payload_bytes':keys*size}.items():equal(row[k],v,k)
    sec=number(row['seconds'],'duration');require(sec>0,'duration')
    ratio(row['ops_per_sec'],ops/sec,'throughput');latency(row['latency'],ops)
    c=counts(clients,keys,ops,row['distribution'],row['read_ratio'])
    for k,n in c.items():
        if n:latency(row['latency_by_type'][k],n)
        else:equal(row['latency_by_type'][k],None,k)
    equal(row['read_payload_bytes'],c['read']*size,'read payload')
    equal(row['write_payload_bytes'],c['write']*size,'write payload')
    allocated=integer(row['allocated_file_bytes'],'allocated bytes',1)
    integer(row['apparent_file_bytes'],'apparent bytes',1)
    ratio(row['allocated_to_payload_ratio'],allocated/(keys*size),'allocation ratio')
    for phase in ('process_before','process_after'):
        p=row[phase]
        for k in ('rss_bytes','hwm_bytes','read_bytes','write_bytes','cpu_ticks'):integer(p[k],k)
        require(0<p['rss_bytes']<=p['hwm_bytes'],'RSS/HWM')
    for k in ('read_bytes','write_bytes','cpu_ticks'):
        n=integer(row['process_delta'][k],k)
        equal(n,row['process_after'][k]-row['process_before'][k],k)
    for kind in ('read','write'):
        n=row[kind+'_payload_bytes'];v=row['process_'+kind+'_io_to_payload_ratio']
        if n:ratio(v,row['process_delta'][kind+'_bytes']/n,kind+' I/O ratio')
        else:equal(v,None,kind+' I/O ratio')
    engine=row['engine'];t=row['telemetry_delta'];layout=row['layout']
    if engine==ENGINES[0]:equal(t,{},'Redis telemetry');equal(layout,{},'Redis layout')
    else:
        for k in ('commit_errors','request_admission_rejections','response_timeouts'):equal(t[k],0,k)
        equal(integer(t['l1_hits'],'hits')+integer(t['l1_misses'],'misses'),c['read'],'read accounting')
        equal(t['commit_attempts'],c['write'],'write accounting')
        equal(layout['page_cache_bytes'],page*MIB,'page cache')
        if engine.startswith('rustcache-v2-'):equal(layout['storage_chunk_bytes'],chunk*1024,'chunk size')
        else:require('storage_chunk_bytes' not in layout,'unexpected V1 chunk')
def compare(rows,clients,keys,size,ops,engines,pipelines,profiles=PROFILES):
    matrix(rows,['engine','distribution','read_ratio','pipeline'],
           {(e,d,r,p) for e in engines for d,r in profiles for p in pipelines})
    for row in rows:row_check(row,clients,keys,size,ops)
def tuning(rows,clients,keys,size,ops):
    actual=[]
    for row in rows:
        for k,v in {'engine':'rustcache-v2-hybrid','distribution':'uniform','read_ratio':.50,'pipeline':1}.items():equal(row[k],v,k)
        layout=row['layout'];chunk=integer(layout['storage_chunk_bytes'],'chunk',1);page=integer(layout['page_cache_bytes'],'page',1)
        require(chunk%1024==0 and page%MIB==0,'unaligned layout')
        pair=(chunk//1024,page//MIB);require(pair in tuning_cases(),'unexpected layout')
        actual.append(pair);row_check(row,clients,keys,size,ops,*pair)
    require(len(actual)==6 and set(actual)==set(tuning_cases()),'missing or duplicate tuning')
def runtime(x):
    digest(x['binary_sha256'],'V2 binary');digest(x['default_binary_sha256'],'V1 binary')
    require(x['binary_sha256']!=x['default_binary_sha256'],'same binary')
    for k,v in {'clients':2,'keys':64,'value_bytes':65536,'operations_per_case':128}.items():equal(x[k],v,k)
    for k in ACCEPTANCE:equal(x['acceptance'][k],'PASS',k)
    compare(x['cases'],2,64,65536,128,V2_ENGINES,PIPELINES)
    compare(x['large_value_cases'],2,64,MIB,64,V2_ENGINES[1:],(1,),(('uniform',.50),))
    tuning(x['tuning_cases'],2,64,256*1024,64)
def dataset(x):
    equal(x['storage_format'],'v2','dataset format');validate_dataset(x)
    equal(x['initialization']['exit_code'],0,'init')
    accounting(x['restart_initial'],256*MIB,4*MIB)
    equal([p['records'] for p in x['read_checkpoints']],[80,160,240,320],'read checkpoints')
    for p in x['read_checkpoints']:accounting(p['memory'],256*MIB,4*MIB)
    fields=dict(t.split('=',1) for t in x['offline_check']['stdout'].split() if '=' in t)
    equal(fields['storage_format_version'],'2','offline format')
def ack(x):
    equal(x['storage_format'],'v2','ACK format');validate_ack(x)
    for r in x['trials']:
        for k in ('integrity_after_crash','integrity_after_recovery_write'):
            require('storage_format_version=2' in r[k],k)
def mixed_detail(x,duration):
    """Validate measured workload progress and disk snapshots, not hardware targets."""
    equal(x['evidence_schema'],2,'mixed evidence schema')
    equal(x['memory_mib'],256,'mixed memory')
    elapsed=number(x['elapsed_seconds'],'elapsed seconds')
    rows=x['workers_result']
    matrix(rows,['worker'],{(w,) for w in range(4)})
    final=[0]*4
    for row in rows:
        w=integer(row['worker'],'worker')
        rounds=integer(row['rounds'],'worker rounds',8)
        equal(row['operations'],9*rounds,'worker operations')
        total=number(row['total_ms'],'worker total latency')
        maximum=number(row['max_ms'],'worker max latency')
        require(0<maximum<=total,'worker latency')
        expected=[rounds-((rounds-1-k)%16) if rounds>=k+1 else 0 for k in range(16)]
        equal(row['revisions'],expected,'worker final revisions')
        require(all(type(v) is int for v in row['revisions']),'revision types')
        final[w]=rounds
    equal(x['operations'],9*sum(final),'aggregate operations')
    def disk(row):
        for k in ('file_length_bytes','allocated_file_bytes','filesystem_available_bytes'):
            integer(row[k],k)
        # Allocation is not cumulative device writes; no universal
        # allocated <= apparent invariant or unapproved size ceiling.
    for phase in ('initial_disk','before_kill_disk','after_restart_disk'):
        disk(x[phase])
    require(x['initial_disk']['filesystem_available_bytes']>=1024*MIB,'initial disk headroom')
    accounting(x['initial_memory'],256*MIB,4*MIB)
    previous=[0]*4;at=0;peak=x['initial_memory']['peak_bytes']
    samples=x['periodic_memory']
    for sample in samples:
        now=number(sample['elapsed_seconds'],'sample time')
        require(at<now<=elapsed,'sample ordering')
        accounting(sample,256*MIB,4*MIB)
        require(sample['peak_bytes']>=peak,'peak decreased before restart')
        peak=sample['peak_bytes']
        disk(sample['disk'])
        progress=sample['completed_rounds']
        require(isinstance(progress,list) and len(progress)==4,'worker progress shape')
        for i,n in enumerate(progress):
            integer(n,'completed rounds')
            require(previous[i]<=n<=final[i],'worker progress regression or overflow')
        if duration>=30:require(now-at<=90,'periodic evidence gap')
        previous=progress;at=now
    require(x['before_kill_memory']['peak_bytes']>=peak,'final peak decreased')
    if duration>=30:
        require(elapsed-at<=90,'missing final workload samples')
def mixed(x,duration):
    equal(x['storage_format'],'v2','mixed format');validate_mixed(x,duration)
    mixed_detail(x,duration)
    for phase in ('telemetry_before','telemetry_after'):equal(x[phase]['storage_format_version'],2,phase)
    if duration==1800:
        require(re.fullmatch('sha256:[0-9a-f]{64}',x['image_id']) is not None,'soak image identity')
        equal(x['image_revision'],x['sha'],'soak image revision')
        integer(x['audit_run_id'],'source audit run',1)
        digest(x['audited_archive_sha256'],'audited archive digest')
        digest(x['audited_scan_sha256'],'audited scan digest')
        return x
def hardened(x):
    equal(x['storage_format'],'v2','hardened format')
    require(re.fullmatch('sha256:[0-9a-f]{64}',x['image_id']) is not None,'image identity')
    for k,v in {'verified_records':2,'read_only_root':True,'secret_read_only':True,
                'password_in_environment':False,'uid':10001,'memory_limit_bytes':2048*MIB,
                'memory_plan_mib':544,'active_slots':8,'host_binding':'127.0.0.1'}.items():equal(x[k],v,k)
def native_executable_identity(x):
    candidate=x['binary_sha256'];redis=x['host']['redis_sha256']
    digest(candidate,'native candidate digest');digest(redis,'native Redis digest')
    for row in x['cases']+x['tuning_cases']:
        expected=redis if row['engine']==ENGINES[0] else candidate
        equal(row['started_executable_sha256'],expected,'started executable digest')
        equal(row['restarted_executable_sha256'],expected,'restarted executable digest')

def hardware(x,sha):
    identity(x,sha,'candidate_sha');equal(x['experimental_v2'],True,'experimental matrix')
    # Preserve the existing host and V1 reference contract without changing it.
    reference=dict(x,cases=[r for r in x['cases'] if r['engine'] in ENGINES])
    validate_nvme(reference,sha)
    compare(x['cases'],CLIENTS,KEYS,SIZE,OPS,V2_ENGINES,PIPELINES)
    tuning(x['tuning_cases'],CLIENTS,KEYS,SIZE,OPS)
    native_executable_identity(x)
    return x['cases']
def full_scale(root,sha,tolerance):
    p=root/'dataset-stress-results.json';w=load(root/'full-scale-acceptance.json',sha,'candidate_sha')
    equal(w['storage_format'],'v2','wrapper format')
    require(re.fullmatch('sha256:[0-9a-f]{64}',w['image_id']) is not None,'image ID')
    # Validate the same bytes whose digest is bound by the wrapper.
    data=p.read_bytes()
    equal(w['dataset_sha256'],hashlib.sha256(data).hexdigest(),'dataset hash')
    raw=json.loads(data)
    equal(raw['image_id'],w['image_id'],'dataset image ID')
    equal(raw['image_revision'],sha,'dataset image revision')
    result=validate_report(raw,sha,tolerance,'v2')
    equal(w['dataset_evidence'],result,'wrapper validation')
    digest(w['audited_archive_sha256'],'full-scale archive digest')
    digest(w['audited_scan_sha256'],'full-scale scan digest')
    return w
def policy(x,rows,sha):
    equal(x['schema'],1,'policy schema');equal(x['candidate_sha'],sha,'policy SHA')
    require(isinstance(x['policy_id'],str) and x['policy_id'].strip(),'policy ID')
    targets=x['targets'];fields=('engine','distribution','read_ratio','pipeline')
    matrix(targets,fields,{tuple(r[k] for k in fields) for r in rows})
    for target in targets:
        row=next(r for r in rows if all(r[k]==target[k] for k in fields))
        low=number(target['min_ops_per_sec'],'minimum throughput')
        high=number(target['max_p99_ms'],'maximum p99')
        alloc=number(target['max_allocated_to_payload_ratio'],'maximum allocation')
        require(min(low,high,alloc)>0,'positive targets')
        require(row['ops_per_sec']>=low and row['latency']['p99_ms']<=high and row['allocated_to_payload_ratio']<=alloc,'performance or allocation target failed')
def bound_json(path,expected,label):
    # Parse precisely the bytes whose digest was verified.
    data=path.read_bytes()
    equal(expected,hashlib.sha256(data).hexdigest(),label)
    return json.loads(data)

def dependency_security(root,sha):
    x=load(root/'summary.json',sha,'candidate_sha')
    digest(x['lock_sha256'],'lock digest')
    rustsec.validate_version(x['scanner_version'])
    require(re.fullmatch('[0-9a-f]{40}',x['advisory_db_revision']) is not None,'RustSec DB revision')
    integer(x['audit_unix_seconds'],'audit time',1)
    raw=bound_json(root/'audit.json',x['audit_sha256'],'raw RustSec report hash')
    result=rustsec.validate(raw,x['scanner_exit'])
    for k,v in result.items():equal(x[k],v,k)
    return x

def image_security(root,sha):
    x=load(root/'summary.json',sha,'candidate_sha')
    equal(x['storage_format'],'v2','image audit format')
    equal(x['runtime_variant'],'original','candidate recipe variant')
    equal(x['scanner_version'],trivy.VERSION,'scanner version')
    for k in ('lock_sha256','dockerfile_sha256','scanner_sha256','database_sha256','image_archive_sha256'):
        digest(x[k],k)
    equal(x['dockerfile_sha256'],sha256(root/'Dockerfile.effective'),'effective recipe')
    equal(x['effective_dockerfile_sha256'],x['dockerfile_sha256'],'original recipe digest')
    require(re.fullmatch('sha256:[0-9a-f]{64}',x['image_id']) is not None,'image identity')
    archive=x['archive_identity']
    for value in [archive['config_id'],*archive['diff_ids']]:
        require(re.fullmatch('sha256:[0-9a-f]{64}',value) is not None,'archive digest')
    require(bool(archive['diff_ids']),'missing layers')
    checked=datetime.datetime.fromisoformat(x['database_checked_at'])
    require(checked.tzinfo is not None,'DB check timezone')
    ratio(x['database_age_seconds']+300,trivy.validate_db(x['database'],checked)+300,'DB age')
    runtime=bound_json(root/'hardened-runtime-results.json',x['runtime_regression_sha256'],'runtime evidence hash')
    identity(runtime,sha)
    hardened(runtime);equal(runtime['image_id'],x['image_id'],'runtime scanned image')
    raw=bound_json(root/'scan.json',x['scan_sha256'],'raw image report hash')
    result=trivy.validate_scan(raw,x['image_id'],archive)
    for k,v in result.items():equal(x[k],v,k)
    equal(x['triage'],trivy.triage_findings(raw),'triage evidence')
    return x

def match_soak_image(soak,image):
    equal(soak['image_id'],image['image_id'],'same scanned and soaked image')
    equal(soak['audited_archive_sha256'],image['image_archive_sha256'],'same scanned archive')
    equal(soak['audited_scan_sha256'],image['scan_sha256'],'same raw scan')

def consolidate(sha,development,soak=None,full=None,nvme=None,targets=None,tolerance=0,dependency=None,image=None):
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA')
    require(type(tolerance) is int and 0<=tolerance<=4*MIB and tolerance%MIB==0,'invalid tolerance')
    gates={}
    errors=(OSError,ValueError,TypeError,KeyError,IndexError,OverflowError,StopIteration,AttributeError,AssertionError)
    def gate(name,paths,check):
        if not paths or any(p is None or not p.is_file() for p in paths):
            gates[name]={'status':'NOT_RUN'};return None
        try:
            # Validators and reported digests must use the same private copies.
            with tempfile.TemporaryDirectory(prefix='rustcache-gate-') as tmp:
                snapshots=[];hashes={}
                for path in paths:
                    data=path.read_bytes()
                    snapshot=pathlib.Path(tmp)/path.name
                    with snapshot.open('xb') as out:out.write(data)
                    snapshots.append(snapshot)
                    hashes[str(path)]=hashlib.sha256(data).hexdigest()
                result=check(snapshots)
            gates[name]={'status':'PASS','sha256':hashes}
            return result
        except errors as exc:
            gates[name]={'status':'FAIL','error':str(exc)};return None
    def link_gate(name,left,left_path,left_value,right_path,right_value):
        try:
            match_soak_image(left_value,right_value)
            # Bind identity to the snapshots already checked, never re-read inputs.
            gates[name]={'status':'PASS','sha256':{
                str(left_path):gates[left]['sha256'][str(left_path)],
                str(right_path):gates['image_scan_content']['sha256'][str(right_path)]}}
        except errors as exc:
            gates[name]={'status':'FAIL','error':str(exc)}
    for name,filename,check in [('runtime','v2-runtime-results.json',runtime),
                                ('hardened_runtime','v2-hardened-runtime-results.json',hardened),
                                ('scaled_memory','v2-dataset-stress-results.json',dataset),
                                ('ambiguous_ack','v2-ambiguous-ack-results.json',ack),
                                ('mixed_recovery','v2-mixed-stress-results.json',lambda x:mixed(x,15))]:
        path=development/filename
        gate(name,[path],lambda files,check=check:check(load(files[0],sha)))
    scaled=all(g['status']=='PASS' for g in gates.values())
    soak_result=gate('soak_30min',[soak],lambda files:mixed(load(files[0],sha),1800))
    full_result=gate('dataset_20gib',[full/'dataset-stress-results.json',full/'full-scale-acceptance.json'] if full else [],lambda files:full_scale(files[0].parent,sha,tolerance))
    rows=gate('nvme',[nvme],lambda files:hardware(read_json(files[0]),sha))
    if targets is None:gates['performance_targets']={'status':'PENDING'}
    elif rows is None:gates['performance_targets']={'status':'BLOCKED'}
    else:gate('performance_targets',[targets],lambda files:policy(read_json(files[0]),rows,sha))
    dep=gate('rustsec_content',[dependency/'summary.json',dependency/'audit.json'] if dependency else [],lambda files:dependency_security(files[0].parent,sha))
    img=gate('image_scan_content',[image/'summary.json',image/'scan.json',image/'Dockerfile.effective',image/'hardened-runtime-results.json'] if image else [],lambda files:image_security(files[0].parent,sha))
    for name,result in [('rustsec_content',dep),('image_scan_content',img)]:
        if result is not None and result['status']!='PASS':
            gates[name]['status']='REVIEW_REQUIRED'
    if dep is not None and img is not None:
        gates['audit_lock_consistency']={'status':'PASS' if dep['lock_sha256']==img['lock_sha256'] else 'FAIL'}
    else:gates['audit_lock_consistency']={'status':'BLOCKED'}
    if soak_result is not None and img is not None:
        link_gate('audited_soak_identity','soak_30min',soak,soak_result,image/'summary.json',img)
    else:gates['audited_soak_identity']={'status':'BLOCKED'}
    if full_result is not None and img is not None:
        link_gate('audited_full_scale_identity','dataset_20gib',full/'full-scale-acceptance.json',full_result,image/'summary.json',img)
    else:gates['audited_full_scale_identity']={'status':'BLOCKED'}
    return {'candidate_sha':sha,'storage_format':'v2','gates':gates,'scaled_evidence_complete':scaled,
            'technical_content_complete':all(g['status']=='PASS' for g in gates.values()),
            'external_gates':dict.fromkeys(('ci_provenance','backup_enospc_ci_steps','dependency_review','v2_image_scan','manual_approval'),'PENDING'),
            'release_authorized':False,'scope':'content checks only, never authorizes release'}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True);p.add_argument('--development',required=True,type=pathlib.Path)
    for name in ('soak','full-scale','nvme','policy','dependency','image'):p.add_argument('--'+name,type=pathlib.Path)
    p.add_argument('--peak-tolerance-mib',type=int,default=0);p.add_argument('--scaled-only',action='store_true')
    p.add_argument('--output',required=True,type=pathlib.Path)
    a=p.parse_args();r=consolidate(a.sha,a.development,a.soak,a.full_scale,a.nvme,a.policy,a.peak_tolerance_mib*MIB,a.dependency,a.image)
    with a.output.open('x') as out:json.dump(r,out,indent=2,allow_nan=False);out.write('\n')
    print(json.dumps(r,indent=2))
    return 0 if r['scaled_evidence_complete' if a.scaled_only else 'technical_content_complete'] else 1
if __name__=='__main__':raise SystemExit(main())

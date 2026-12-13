"""Validate instrumented V2 page-cache experiment; no hardware/release approval."""
import argparse,hashlib,json,math,pathlib,re
from evidence import require,equal,matrix,latency,MIB

FIELDS=('read_bytes','write_bytes','cancelled_write_bytes')
def integer(x,label,minimum=0):
    require(type(x) is int and x>=minimum,label)
    return x
def number(x,label,minimum=0):
    require(type(x) in (float,int) and math.isfinite(x) and x>=minimum,label)
    return x
def close(x,y,label):
    require(math.isclose(number(x,label),y,rel_tol=1e-9,abs_tol=1e-12),label)
def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def phase(row,count,payload,before,after):
    equal(row['operations'],count,'phase operations')
    seconds=number(row['seconds'],'phase seconds')
    require(seconds>0,'zero phase duration')
    close(row['ops_per_sec'],count/seconds,'phase throughput')
    latency(row)
    integer(row['process_peak_rss_bytes'],'process peak RSS',1)
    equal(row['write_payload_bytes'],payload,'write payload')
    for k in ('process_io_before','process_io_after','process_io_delta'):
        equal(sorted(row[k]),sorted(FIELDS),'process I/O field coverage')
        for v in row[k].values():integer(v,k)
    for k in FIELDS:
        equal(row['process_io_delta'][k],row['process_io_after'][k]-row['process_io_before'][k],k+' delta')
    if payload:close(row['process_write_io_to_payload_ratio'],row['process_io_delta']['write_bytes']/payload,'process write ratio')
    else:equal(row['process_write_io_to_payload_ratio'],None,'no write payload ratio')
    n=integer(after['page_cache_evictions'],'after evictions')-integer(before['page_cache_evictions'],'before evictions')
    require(n>=0,'eviction counter regressed')
    equal(row['page_cache_evictions'],n,'phase eviction delta')
    equal(after['commit_errors'],before['commit_errors'],'commit errors')
    for k in ('request_admission_rejections','response_timeouts','logical_bytes'):
        equal(after[k],before[k],k)
    equal(after['storage_commit_uncertain'],0,'storage certainty')
    return {'ops_per_sec':row['ops_per_sec'],'p99_ms':row['p99_ms'],
            'peak_rss_bytes':row['process_peak_rss_bytes'],'page_cache_evictions':n,
            'process_io_delta':row['process_io_delta'],'process_write_io_to_payload_ratio':row['process_write_io_to_payload_ratio']}
def validate(x,sha,binary_digest):
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA')
    require(re.fullmatch('[0-9a-f]{64}',binary_digest) is not None,'binary digest')
    equal(x['sha'],sha,'candidate SHA');equal(x['binary_sha256'],binary_digest,'binary digest')
    equal(x['complete'],True,'complete');require('error' not in x,'artifact reports error')
    equal(x['storage_format'],'v2','format')
    for k in ('require_page_metrics','changed_writes','require_process_io'):equal(x[k],True,k)
    for k,n in (('workers',4),('keys',32),('payload_bytes',MIB)):equal(x[k],n,k)
    matrix(x['cases'],['mode','page_cache_mib'],{(m,p) for m in ('disk','hybrid') for p in (8,32,64)})
    results=[]
    logical=32*(MIB+8)+sum(len(f'ttl:{w}:{k}') for w in range(4) for k in range(8))
    for r in x['cases']:
        page=integer(r['page_cache_mib'],'page cache',1)
        equal(r['storage_format'],'v2','case format');equal(r['page_cache_metrics_available'],True,'metrics')
        equal(r['configured_page_bytes'],page*MIB,'configured page bytes')
        hot=16 if r['mode']=='hybrid' else 0
        equal(r['planned_memory_mib'],64+8+page+hot+128,'planned memory')
        equal(r['logical_bytes'],logical,'logical bytes')
        equal(r['verified_records'],32,'verified records');equal(r['recovered_records'],32,'recovered records')
        integer(r['file_length_bytes'],'file length',logical);integer(r['allocated_file_bytes'],'allocated bytes',1)
        tokens=[t.split('=',1) for t in r['integrity'].split() if '=' in t]
        fields=dict(tokens);equal(len(tokens),len(fields),'duplicate integrity field')
        for k,v in [('integrity','ok'),('entries','32'),('ttl_entries','0'),('logical_bytes',str(logical)),('storage_format_version','2'),('maintenance_page_cache_configured_bytes',str(page*MIB))]:
            equal(fields[k],v,'offline '+k)
        t=r['telemetry'];b,a,c,e=[t[k] for k in ('before','after_ttl','after_read','after_write')]
        for snapshot in (b,a,c,e):
            for k,v in [('storage_format_version',2),('page_cache_metrics_available',1),('page_cache_configured_bytes',page*MIB),('l1_capacity_bytes',hot*MIB),('logical_bytes',logical),('request_slot_limit',4),('planned_memory_mb',r['planned_memory_mib']),('memory_budget_mb',320),('storage_commit_uncertain',0),('commit_errors',0),('request_admission_rejections',0),('response_timeouts',0)]:
                equal(snapshot[k],v,k)
            for k in ('l1_hits','l1_misses','l1_entries','commit_attempts','expiry_only_commits','metadata_mutations'):integer(snapshot[k],k)
        for k in ('expiry_only_commits','metadata_mutations','commit_attempts'):equal(a[k]-b[k],128,k)
        for k in ('l1_hits','l1_misses','l1_entries'):equal(a[k],b[k],k)
        hits=c['l1_hits']-a['l1_hits'];misses=c['l1_misses']-a['l1_misses']
        require(hits>=0 and misses>=0,'read counter regressed');equal(hits+misses,128,'read accounting')
        if not hot:equal(hits,0,'disk-only hits')
        close(r['reads']['l1_hit_ratio'],hits/128,'hit ratio')
        equal(c['commit_attempts'],a['commit_attempts'],'read commits')
        equal(e['commit_attempts']-c['commit_attempts'],64,'changed write commits')
        phases={'ttl':phase(r['ttl'],128,0,b,a),'reads':phase(r['reads'],128,0,a,c),'changed_writes':phase(r['changed_writes'],64,64*MIB,c,e)}
        peaks=[p['peak_rss_bytes'] for p in phases.values()]
        require(peaks==sorted(peaks),'process high water regressed')
        for left,right in [('ttl','reads'),('reads','changed_writes')]:
            for k in FIELDS:require(r[right]['process_io_before'][k]>=r[left]['process_io_after'][k],'inter-phase I/O regressed')
        results.append({'mode':r['mode'],'page_cache_mib':page,'phases':phases,'verified_records':32,'recovered_records':32})
    return results

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True);p.add_argument('--binary',type=pathlib.Path,required=True)
    p.add_argument('--input',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    report={'candidate_sha':a.sha,'scope':'development page-cache evidence content only','complete':False,
            'hardware_acceptance':'NOT_EVALUATED','performance_policy':'NOT_EVALUATED','release_authorized':False}
    try:
        raw=a.input.read_bytes();binary_digest=digest(a.binary)
        report.update(raw_sha256=hashlib.sha256(raw).hexdigest(),binary_sha256=binary_digest)
        report['cases']=validate(json.loads(raw),a.sha,binary_digest);report['complete']=True
    except (OSError,ValueError,TypeError,KeyError,IndexError,OverflowError) as exc:report['error']=str(exc)
    a.output.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
    print(json.dumps(report,indent=2,allow_nan=False))
    return 0 if report['complete'] else 1
if __name__=='__main__':raise SystemExit(main())

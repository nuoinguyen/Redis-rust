"""Descriptive performance diagnostics for validated native benchmark cases.

No new measurement, hardware attestation, causal inference or quality gate.
CPU ticks and process I/O are scoped to the original workload counter window.
"""
import math,statistics
from runtime_prune_full_scale import require
from runtime_local_comparison import ENGINES,case_plan

DIMS=('engine','distribution','read_ratio','pipeline')
LATENCY_TYPES=('read','write','hot_read','other_read')

def ratio(n,d):
    if d==0:return None
    value=n/d
    require(math.isfinite(value),'nonfinite diagnostic ratio')
    return value

def case_metrics(row):
    """Called only after the original workload/row validator succeeds."""
    before=row['process_before'];after=row['process_after'];delta=row['process_delta']
    require(after['hwm_bytes']>=before['hwm_bytes'],'process HWM decreased')
    ops=row['operations'];seconds=row['seconds'];payload=row['logical_payload_bytes']
    t=row['telemetry_delta']
    m=dict(ops_per_sec=row['ops_per_sec'],
        p99_ms=row['latency']['p99_ms'],
        cpu_ticks_per_operation=ratio(delta['cpu_ticks'],ops),
        cpu_ticks_per_second=ratio(delta['cpu_ticks'],seconds),
        rss_before_bytes=before['rss_bytes'],rss_after_bytes=after['rss_bytes'],
        rss_change_bytes=after['rss_bytes']-before['rss_bytes'],
        hwm_after_bytes=after['hwm_bytes'],
        hwm_growth_bytes=after['hwm_bytes']-before['hwm_bytes'],
        hwm_to_logical_payload_ratio=ratio(after['hwm_bytes'],payload),
        process_read_bytes=delta['read_bytes'],process_write_bytes=delta['write_bytes'],
        process_read_bytes_per_operation=ratio(delta['read_bytes'],ops),
        process_write_bytes_per_operation=ratio(delta['write_bytes'],ops),
        process_read_mib_per_second=ratio(delta['read_bytes'],seconds*1024**2),
        process_write_mib_per_second=ratio(delta['write_bytes'],seconds*1024**2),
        process_read_io_to_payload_ratio=ratio(delta['read_bytes'],row['read_payload_bytes']),
        process_write_io_to_payload_ratio=ratio(delta['write_bytes'],row['write_payload_bytes']),
        allocated_to_payload_ratio=ratio(row['allocated_file_bytes'],payload),
        apparent_to_payload_ratio=ratio(row['apparent_file_bytes'],payload),
        l1_hit_ratio=ratio(t['l1_hits'],t['l1_hits']+t['l1_misses']) if t else None,
        l1_miss_ratio=ratio(t['l1_misses'],t['l1_hits']+t['l1_misses']) if t else None,
        configured_page_cache_bytes=row['layout'].get('page_cache_bytes'),
        storage_chunk_bytes=row['layout'].get('storage_chunk_bytes'))
    for kind in LATENCY_TYPES:
        lat=row['latency_by_type'][kind]
        m[kind+'_p99_ms']=lat['p99_ms'] if lat is not None else None
        m[kind+'_count']=lat['count'] if lat is not None else 0
    # Ratios of percentiles, not percentiles of individual ratios.
    m['write_to_read_p99_ratio']=ratio(m['write_p99_ms'],m['read_p99_ms']) if (
        m['write_p99_ms'] is not None and m['read_p99_ms'] is not None) else None
    m['other_to_hot_read_p99_ratio']=ratio(m['other_read_p99_ms'],m['hot_read_p99_ms']) if (
        m['other_read_p99_ms'] is not None and m['hot_read_p99_ms'] is not None) else None
    for name,v in m.items():
        require(v is None or (type(v) in (int,float) and math.isfinite(v)),'invalid diagnostic '+name)
    return m

def observed(values):
    available=[v for v in values if v is not None]
    if not available:return dict(status='NOT_AVAILABLE',samples=0,total_samples=len(values),
        median=None,min=None,max=None)
    return dict(status='OBSERVED' if len(available)==len(values) else 'PARTIAL',
        samples=len(available),total_samples=len(values),median=statistics.median(available),
        min=min(available),max=max(available))

# Relative comparisons use paired repeats, never divide medians from unrelated
# runs. Zero denominators and unavailable measurements remain unevaluable.
RELATIVE=('ops_per_sec','p99_ms','cpu_ticks_per_operation','hwm_after_bytes',
          'process_read_bytes_per_operation','process_write_bytes_per_operation',
          'allocated_to_payload_ratio','read_p99_ms','write_p99_ms')
def paired(a,b):
    return {k:observed([ratio(x[k],y[k]) if x[k] is not None and y[k] is not None else None
                       for x,y in zip(a,b)]) for k in RELATIVE}

def diagnose(repeats):
    require(bool(repeats),'no validated cases')
    indexed=[]
    for i,rows in enumerate(repeats):
        keys=case_plan(i)
        require(len(rows)==len(keys),'incomplete diagnostic matrix')
        index={}
        for key,row in zip(keys,rows):
            require(tuple(row[k] for k in DIMS)==key,'diagnostic case order mismatch')
            index[key]=case_metrics(row)
        indexed.append(index)
    def series(key):return [x[key] for x in indexed]
    out=[]
    for key in case_plan(0):
        engine,dist,read,pipeline=key
        samples=series(key)
        redis=series((ENGINES[0],dist,read,pipeline))
        record=dict(zip(DIMS,key),metrics={k:observed([s[k] for s in samples]) for k in samples[0]},
                    relative_to_redis=paired(samples,redis))
        if engine==ENGINES[2]:
            record['relative_to_v2_disk']=paired(samples,series((ENGINES[1],dist,read,pipeline)))
        if pipeline==16:
            record['relative_to_pipeline_1']=paired(samples,series((engine,dist,read,1)))
        # Rank no hypothetical bottlenecks. Report only whether directly
        # observable counters are available for further investigation.
        record['diagnostic_coverage']={
            'cpu':'TICKS_ONLY_NO_CPU_UTILIZATION',
            'memory':'PROCESS_RSS_HWM_NO_CACHE_RESIDENCY',
            'disk_io':'PROCESS_BYTES_NO_DEVICE_LATENCY',
            'cache':'L1_COUNTERS' if engine!=ENGINES[0] else 'NOT_AVAILABLE',
            'latency':'CLIENT_OBSERVED_INCLUDES_PIPELINE_WAIT'}
        out.append(record)
    return dict(schema=1,scope='NATIVE_BOTTLENECK_OBSERVATIONS_ONLY',
        status='DESCRIPTIVE_METRICS',release_authorized=False,causal_bottleneck='NOT_ESTABLISHED',
        repeat_count=len(repeats),cases=out,
        missing_measurements=['CPU tick frequency and precise counter interval',
            'per-thread CPU and scheduler wait','device latency, queue depth and utilization',
            'fsync timing and storage lock contention','page cache residency and eviction',
            'hardware memory pressure and disk media write amplification'],
        caveats=['Process counter snapshots include surrounding INFO overhead; rates use workload elapsed seconds.',
            'RSS/HWM are not cgroup memory. HWM includes preload and warmup. Configured page cache is not resident usage.',
            'Process I/O bytes are not physical device or NAND bytes; zero does not prove no storage access.',
            'L1 hits/misses are not OS page cache hits. Hot-key group latency is not cache-hit latency.',
            'Ratios are paired within each repeat; ranges are descriptive, not confidence intervals or causal effects.',
            'P99 uses client-observed batch elapsed time; comparisons across pipeline sizes change workload behavior.'])

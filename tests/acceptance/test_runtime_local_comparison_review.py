import copy,hashlib,json,pathlib,tempfile,unittest
from runtime_local_comparison_review import *
from v2_release_gate import counts
from runtime_local_comparison import MIB

def write(root,sha=SHA,binary='a'*64,seconds=1):
    root.mkdir()
    w=dict(schema=2,scope='LOCAL_NATIVE_COMPARISON_ONLY',candidate_sha=sha,workload_sha=SHA,
        complete=True,release_authorized=False,resource_cleanup='PASS',performance_policy='NOT_EVALUATED',
        native_nvme='NOT_RUN',memory_cap='NOT_ENFORCED',image_identity='NOT_APPLICABLE_NATIVE_BUILD',
        clients=CLIENTS,keys=KEYS,value_bytes=SIZE,operations_per_case=OPS,requested_repeats=1,
        binary_sha256=binary,redis_sha256='b'*64,lock_sha256='c'*64,
        redis_version='fixture Redis',rustc_version='fixture rustc',cargo_version='fixture cargo',
        durability='fixture',host=dict(cpus=4,available_memory_bytes=4*1024**3,data_device=1,
            kernel='fixture',architecture='x86_64',cpu_affinity=[0,1,2,3]),repeats=[[]])
    for i,(e,d,r,p) in enumerate(case_plan(0)):
        c=counts(CLIENTS,KEYS,OPS,d,r)
        def lat(n):return dict(count=n,p50_ms=1,p95_ms=2,p99_ms=3,max_ms=4)
        proc=dict(rss_bytes=1,hwm_bytes=2,read_bytes=0,write_bytes=0,cpu_ticks=0)
        exe=w['redis_sha256'] if e==ENGINES[0] else binary
        duration=seconds if e!=ENGINES[0] else 1
        # Different synthetic raw values for independent fixture runs,
        # including the Redis control, without changing its throughput.
        if seconds!=1:proc['hwm_bytes']=3
        row=dict(engine=e,distribution=d,read_ratio=r,pipeline=p,clients=CLIENTS,keys=KEYS,
            value_bytes=SIZE,operations=OPS,verified_records=KEYS,recovered_records=KEYS,
            errors=0,logical_payload_bytes=KEYS*SIZE,seconds=duration,ops_per_sec=OPS/duration,
            latency=lat(OPS),latency_by_type={k:lat(n) if n else None for k,n in c.items()},
            read_payload_bytes=c['read']*SIZE,write_payload_bytes=c['write']*SIZE,
            allocated_file_bytes=KEYS*SIZE,apparent_file_bytes=KEYS*SIZE,allocated_to_payload_ratio=1,
            process_before=proc,process_after=proc.copy(),process_delta=dict.fromkeys(('read_bytes','write_bytes','cpu_ticks'),0),
            process_read_io_to_payload_ratio=0,process_write_io_to_payload_ratio=0,
            telemetry_delta={} if e==ENGINES[0] else dict(commit_errors=0,request_admission_rejections=0,
                response_timeouts=0,l1_hits=0,l1_misses=c['read'],commit_attempts=c['write']),
            layout={} if e==ENGINES[0] else dict(page_cache_bytes=64*MIB,storage_chunk_bytes=60*1024),
            started_executable_sha256=exe,restarted_executable_sha256=exe)
        raw=json.dumps(row).encode();(root/f'r1-c{i+1}.json').write_bytes(raw)
        w['repeats'][0].append(dict(row,raw_sha256=hashlib.sha256(raw).hexdigest()))
    w['summary']=summarize(w['repeats'])
    (root/'local-native-comparison.json').write_text(json.dumps(w))
    return w

class Tests(unittest.TestCase):
    def test_review_and_ab(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            write(root/'a');write(root/'b','d'*40,'e'*64,.5)
            a=review(root/'a');b=review(root/'b')
            self.assertEqual(len(a['summary']),12)
            with self.assertRaises(ValueError):compare_candidates(a,b,False)
            out=compare_candidates(a,b,True)
            row=next(r for r in out['results'] if r['engine']==ENGINES[2])
            self.assertEqual(row['metrics']['ops_per_sec']['relative_change_percent'],100)
            self.assertFalse(out['release_authorized'])
            b['environment']['kernel']='changed'
            with self.assertRaises(ValueError):compare_candidates(a,b,True)
    def test_reject_incomplete_and_tampered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'a';w=write(root)
            file=root/'local-native-comparison.json'
            for change in ('summary','repeat','case','identity','approval'):
                x=copy.deepcopy(w)
                if change=='summary':x['summary'][0]['ops_per_sec']['median']=999
                if change=='repeat':x['requested_repeats']=2
                if change=='case':x['repeats'][0].pop()
                if change=='identity':x['binary_sha256']='f'*64
                if change=='approval':x['release_authorized']=True
                file.write_text(json.dumps(x))
                with self.subTest(change=change),self.assertRaises(ValueError):review(root)
            file.write_text(json.dumps(w))
            p=root/'r1-c1.json';p.write_bytes(p.read_bytes()+b' ')
            with self.assertRaises(ValueError):review(root)

    def test_bottleneck_observations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'run';write(root)
            base=review(root);full=review(root,include_diagnostics=True)
            diag=full.pop('diagnostics')
            self.assertEqual(base,full)
            self.assertEqual(len(diag['cases']),12)
            self.assertEqual(diag['causal_bottleneck'],'NOT_ESTABLISHED')
            self.assertFalse(diag['release_authorized'])
            redis=next(r for r in diag['cases'] if r['engine']==ENGINES[0])
            hybrid=next(r for r in diag['cases'] if r['engine']==ENGINES[2] and r['pipeline']==16)
            self.assertEqual(redis['metrics']['l1_hit_ratio']['status'],'NOT_AVAILABLE')
            self.assertEqual(hybrid['metrics']['l1_hit_ratio']['median'],0)
            self.assertEqual(hybrid['metrics']['l1_miss_ratio']['median'],1)
            self.assertEqual(hybrid['relative_to_v2_disk']['ops_per_sec']['median'],1)
            self.assertEqual(hybrid['relative_to_pipeline_1']['p99_ms']['median'],1)
            self.assertIsNone(hybrid['relative_to_redis']['cpu_ticks_per_operation']['median'])
            self.assertEqual(hybrid['metrics']['process_read_bytes']['median'],0)
            raw=root/'r1-c1.json';raw.write_bytes(raw.read_bytes()+b' ')
            with self.assertRaises(ValueError):review(root,include_diagnostics=True)

    def test_diagnostic_counter_semantics(self):
        from runtime_local_diagnostics import case_metrics,observed,paired,RELATIVE
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'run';w=write(root)
            row=copy.deepcopy(w['repeats'][0][0])
            row['process_before'].update(rss_bytes=100,hwm_bytes=200)
            row['process_after'].update(rss_bytes=80,hwm_bytes=300,cpu_ticks=1024,write_bytes=4096)
            row['process_delta'].update(cpu_ticks=1024,write_bytes=4096)
            m=case_metrics(row)
            self.assertEqual(m['cpu_ticks_per_operation'],1)
            self.assertEqual(m['rss_change_bytes'],-20)
            self.assertEqual(m['hwm_growth_bytes'],100)
            self.assertEqual(m['process_write_bytes_per_operation'],4)
            self.assertEqual(observed([0,None,4])['status'],'PARTIAL')
            self.assertEqual(observed([0,None,4])['median'],2)
            a=[dict.fromkeys(RELATIVE,2),dict.fromkeys(RELATIVE,9)]
            b=[dict.fromkeys(RELATIVE,1),dict.fromkeys(RELATIVE,3)]
            self.assertEqual(paired(a,b)['ops_per_sec']['median'],2.5)
            row['process_after']['hwm_bytes']=199
            with self.assertRaises(ValueError):case_metrics(row)

if __name__=='__main__':unittest.main()

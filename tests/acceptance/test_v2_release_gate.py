import copy,pathlib,tempfile,unittest
from v2_release_gate import *
class GateTests(unittest.TestCase):
    def test_missing_and_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);sha='a'*40
            r=consolidate(sha,root)
            self.assertFalse(r['scaled_evidence_complete']);self.assertFalse(r['release_authorized'])
            self.assertEqual(r['gates']['runtime']['status'],'NOT_RUN')
            (root/'v2-runtime-results.json').write_text(json.dumps({'sha':'b'*40,'complete':True}))
            self.assertEqual(consolidate(sha,root)['gates']['runtime']['status'],'FAIL')
    def test_row_and_layout(self):
        c=counts(2,64,64,'uniform',.50)
        def lat(n):return {'count':n,'p50_ms':1,'p95_ms':2,'p99_ms':3,'max_ms':4}
        proc={'rss_bytes':1,'hwm_bytes':2,'read_bytes':0,'write_bytes':0,'cpu_ticks':0}
        row={'engine':'rustcache-v2-hybrid','distribution':'uniform','read_ratio':.50,'pipeline':1,
             'clients':2,'keys':64,'value_bytes':128,'operations':64,'verified_records':64,'recovered_records':64,
             'errors':0,'logical_payload_bytes':8192,'seconds':1,'ops_per_sec':64,'latency':lat(64),
             'latency_by_type':{k:lat(n) if n else None for k,n in c.items()},
             'read_payload_bytes':c['read']*128,'write_payload_bytes':c['write']*128,
             'allocated_file_bytes':8192,'apparent_file_bytes':8192,'allocated_to_payload_ratio':1,
             'process_before':proc,'process_after':proc.copy(),'process_delta':dict.fromkeys(('read_bytes','write_bytes','cpu_ticks'),0),
             'process_read_io_to_payload_ratio':0,'process_write_io_to_payload_ratio':0,
             'telemetry_delta':{'commit_errors':0,'request_admission_rejections':0,'response_timeouts':0,
                                'l1_hits':0,'l1_misses':c['read'],'commit_attempts':c['write']},
             'layout':{'page_cache_bytes':64*MIB,'storage_chunk_bytes':60*1024}}
        row_check(row,2,64,128,64)
        for key,value in [('operations',1),('allocated_to_payload_ratio',2),('recovered_records',0),('write_payload_bytes',0)]:
            bad=copy.deepcopy(row);bad[key]=value
            with self.assertRaises(ValueError):row_check(bad,2,64,128,64)
        rows=[]
        for chunk,page in tuning_cases():
            r=copy.deepcopy(row);r['layout']={'page_cache_bytes':page*MIB,'storage_chunk_bytes':chunk*1024};rows.append(r)
        tuning(rows,2,64,128,64)
        rows[0]=rows[1]
        with self.assertRaises(ValueError):tuning(rows,2,64,128,64)
    def test_cross_format(self):
        for check in (dataset,ack,lambda x:mixed(x,15)):
            with self.assertRaises(ValueError):check({'storage_format':'v1'})
    def test_policy_targets(self):
        row={'engine':'rustcache-v2-hybrid','distribution':'uniform','read_ratio':.5,'pipeline':1,
             'ops_per_sec':10,'latency':{'p99_ms':2},'allocated_to_payload_ratio':1.5}
        target={k:row[k] for k in ('engine','distribution','read_ratio','pipeline')}
        target.update(min_ops_per_sec=10,max_p99_ms=2,max_allocated_to_payload_ratio=1.5)
        x={'schema':1,'candidate_sha':'a'*40,'policy_id':'fixture','targets':[target]}
        policy(x,[row],'a'*40)
        target['max_allocated_to_payload_ratio']=1
        with self.assertRaises(ValueError):policy(x,[row],'a'*40)
if __name__=='__main__':unittest.main()

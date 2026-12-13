import json,pathlib,tempfile,unittest
from evidence import validate,accounting,latency,matrix,validate_soak
class EvidenceTests(unittest.TestCase):
    def test_missing_partial_stale_and_duplicate(self):
        sha='a'*40
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            result=validate(root,sha)
            self.assertFalse(result['complete'])
            self.assertEqual(len(result['artifacts']),7)
            p=root/'ambiguous-ack-results.json'
            for fixture in ({'sha':'b'*40,'complete':True},{'sha':sha,'complete':False},
                            {'sha':sha,'complete':True,'trials':[]}):
                p.write_text(json.dumps(fixture))
                self.assertEqual(validate(root,sha)['artifacts'][0]['status'],'FAIL')
            with self.assertRaises(ValueError):matrix([{'a':1},{'a':1}],['a'],{(1,),(2,)})
    def test_soak_rejects_short_or_stale_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'soak.json';sha='a'*40
            for x in ({'sha':'b'*40,'complete':True},
                      {'sha':sha,'complete':False},
                      {'sha':sha,'complete':True,'workers':4,'verified_records':77,'kill_exit_code':137,'duration_requested_seconds':15}):
                p.write_text(json.dumps(x))
                with self.assertRaises(ValueError):validate_soak(p,sha)
    def test_live_memory_sampling_matches_evidence_contract(self):
        import sys
        from unittest.mock import patch
        sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
        from performance import dataset_stress as runner
        calls=[]
        def docker(*args):
            name=args[-1].rsplit('/',1)[-1]
            calls.append(name)
            return {'memory.current':'90','memory.peak':'100','memory.max':'128',
                    'memory.swap.max':'0','memory.events':'oom 0\noom_kill 0'}[name]
        with patch.object(runner,'docker',side_effect=docker):
            sample=runner.accounting('test-container')
        self.assertEqual(calls,['memory.current','memory.peak','memory.max','memory.swap.max','memory.events'])
        runner.check_accounting(sample,128,0)
        accounting(sample,128,0)
        bad=dict(sample,current_bytes=101)
        with self.assertRaises(ValueError):runner.check_accounting(bad,128,0)
        with self.assertRaises(ValueError):accounting(bad,128,0)
    def test_legacy_memory_event_parser_rejects_conflicting_counters(self):
        import sys
        sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
        from performance.dataset_stress import memory_events
        self.assertEqual(memory_events('low 0\nhigh 2\noom 0\noom_kill 0\n'),
                         {'low':0,'high':2,'oom':0,'oom_kill':0})
        self.assertEqual(memory_events('oom 0\noom_kill 0\noom_group_kill 0')['oom_group_kill'],0)
        for raw in ('oom 1\noom 0\noom_kill 0','oom 0\noom_kill 1\noom_kill 0',
                    'oom 0','oom -1\noom_kill 0','oom +0\noom_kill 0',
                    'oom 0\noom_kill 0 extra','oom 0\noom_kill 0\nbad/key 0',
                    'oom 18446744073709551616\noom_kill 0'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                memory_events(raw)
    def test_memory_and_latency(self):
        x={'limit_bytes':100,'swap_limit_bytes':0,'peak_bytes':104,'current_bytes':99,'events':{'oom':0,'oom_kill':0}}
        accounting(x,100,4)
        with self.assertRaises(ValueError):accounting(x,100,0)
        for events in ({},{'oom':0},{'oom_kill':0},[],{'oom':False,'oom_kill':0},
                       {'oom':0,'oom_kill':0.0},{'oom':0,'oom_kill':0,'oom_group_kill':1}):
            with self.subTest(events=events),self.assertRaises(ValueError):
                accounting(dict(x,events=events),100,4)
        for key,value in (('current_bytes',True),('peak_bytes',104.0)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                accounting(dict(x,**{key:value}),100,4)
        accounting(dict(x,events={'oom':0,'oom_kill':0,'oom_group_kill':0}),100,4)
        x['events']['oom_kill']=1
        with self.assertRaises(ValueError):accounting(x,100,4)
        with self.assertRaises(ValueError):latency({'p50_ms':2,'p95_ms':1,'p99_ms':3})
        with self.assertRaises(ValueError):latency({'p50_ms':1,'p95_ms':2,'p99_ms':float('nan')})
class FullScaleTests(unittest.TestCase):
    def test_full_scale_contract(self):
        import copy
        from full_scale import validate_report,DATASET,MEMORY,CLIENTS,PAGE,HOT,FLOOR,PLAN,MIB
        sha='a'*40
        mem={'limit_bytes':MEMORY*MIB,'swap_limit_bytes':0,'current_bytes':MIB,
             'peak_bytes':MEMORY*MIB,'events':{'oom':0,'oom_kill':0}}
        logical=DATASET*(MIB+8)+sum(len(f'data:{i}') for i in range(DATASET))
        lat={'count':DATASET,'p50_ms':1,'p95_ms':2,'p99_ms':3,'max_ms':4}
        disk={'allocated_file_bytes':2*logical,'file_length_bytes':4*logical,'filesystem_available_bytes':FLOOR}
        x={'sha':sha,'complete':True,'dataset_mib':DATASET,'memory_mib':MEMORY,'clients':CLIENTS,
           'page_cache_mib':PAGE,'hot_cache_mib':HOT,'planned_memory_mib':PLAN,'payload_pattern':'shake256',
           'acknowledged_records':DATASET,'verified_records':DATASET,'peak_overshoot_tolerance_bytes':0,
           'required_free_bytes':FLOOR,'logical_bytes':logical,'disk_initial':disk,
           'initial':mem,'before_restart':mem,'after_restart':mem,'write_seconds':100,'verify_seconds':100,
           'write_latency':lat,'read_latency':lat,'disk_after_write':disk,'disk_after_restart':disk,
           'write_checkpoints':[{'records':i,'elapsed_seconds':i/256,'memory':mem} for i in range(256,DATASET+1,256)],
           'offline_check':{'exit_code':0,'stdout':f'integrity=ok entries={DATASET} ttl_entries=0 logical_bytes={logical} maintenance_page_cache_configured_bytes={PAGE*MIB}'}}
        self.assertTrue(validate_report(x,sha,0)['complete'])
        for key,bad in [('sha','b'*40),('complete',False),('verified_records',320),
                        ('payload_pattern','repeat'),('memory_mib',4096),('write_checkpoints',[]),
                        ('peak_overshoot_tolerance_bytes',MIB)]:
            y=copy.deepcopy(x);y[key]=bad
            with self.assertRaises(ValueError):validate_report(y,sha,0)
        y=copy.deepcopy(x);y['after_restart']['events']['oom_kill']=1
        with self.assertRaises(ValueError):validate_report(y,sha,0)
        y=copy.deepcopy(x);y['offline_check']['stdout']=y['offline_check']['stdout'].replace('ttl_entries=0','ttl_entries=1')
        with self.assertRaises(ValueError):validate_report(y,sha,0)
        y=copy.deepcopy(x);y['write_checkpoints'][5]['records']=256
        with self.assertRaises(ValueError):validate_report(y,sha,0)
        # V2 proof cannot satisfy the legacy V1 gate, or omit any V2-specific evidence.
        v2=copy.deepcopy(x)
        v2.update(storage_format='v2',initialization={'exit_code':0},
                  restart_initial=copy.deepcopy(mem),
                  read_checkpoints=[{'records':i,'memory':copy.deepcopy(mem)}
                                    for i in range(DATASET//CLIENTS,DATASET+1,DATASET//CLIENTS)])
        v2['offline_check']['stdout']+=' storage_format_version=2'
        self.assertEqual(validate_report(v2,sha,0,'v2')['storage_format'],'v2')
        with self.assertRaises(ValueError):validate_report(v2,sha,0)
        with self.assertRaises(ValueError):validate_report(x,sha,0,'v2')
        for field in ('initialization','restart_initial','read_checkpoints'):
            y=copy.deepcopy(v2);del y[field]
            with self.assertRaises((KeyError,ValueError)):validate_report(y,sha,0,'v2')
        y=copy.deepcopy(v2);y['read_checkpoints'][0]['memory']['events']['oom_kill']=1
        with self.assertRaises(ValueError):validate_report(y,sha,0,'v2')
        y=copy.deepcopy(v2);y['offline_check']['stdout']=y['offline_check']['stdout'].replace('storage_format_version=2','storage_format_version=1')
        with self.assertRaises(ValueError):validate_report(y,sha,0,'v2')
if __name__=='__main__':unittest.main()

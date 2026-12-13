import copy,pathlib,tempfile,unittest
from release_gate import *
class ReleaseGateTests(unittest.TestCase):
    def fixture(self):
        sha='a'*40
        def lat(count):return {'count':count,'p50_ms':1,'p95_ms':2,'p99_ms':3,'max_ms':4}
        rows=[]
        for e in ENGINES:
            for d,r in PROFILES:
                counts=expected_counts(d,r)
                for p in PIPELINES:
                    proc={'rss_bytes':1024,'hwm_bytes':2048,'read_bytes':1,'write_bytes':2,'cpu_ticks':3}
                    rows.append({'engine':e,'distribution':d,'read_ratio':r,'pipeline':p,
                                 'operations':OPS,'verified_records':KEYS,'recovered_records':KEYS,'errors':0,
                                 'seconds':10,'ops_per_sec':OPS/10,'latency':lat(OPS),
                                 'latency_by_type':{k:lat(v) for k,v in counts.items()},
                                 'allocated_file_bytes':4096,'process_before':proc,'process_after':proc.copy(),
                                 'process_delta':{'read_bytes':0,'write_bytes':0,'cpu_ticks':0},
                                 'telemetry_delta':{} if e==ENGINES[0] else {
                                    **dict.fromkeys(ERRORS,0),'l1_hits':0,'l1_misses':counts['read'],'commit_attempts':counts['write']}})
        return sha,{'candidate_sha':sha,'complete':True,'clients':CLIENTS,'keys':KEYS,'value_bytes':SIZE,
                    'operations_per_case':OPS,'binary_sha256':'b'*64,'host':{'redis_sha256':'c'*64,
                    'cpus_available':8,'memory_bytes':32*1024*MIB,'clock_ticks_per_second':100,
                    'redis_version':'test','rustc':'test','kernel':'test'},
                    'storage':{'transport':'pcie','namespace':'nvme0n1','mount':{'fstype':'ext4','maj:min':'259:1'}},'cases':rows}
    def test_nvme_contract(self):
        sha,x=self.fixture()
        self.assertEqual(len(validate_nvme(x,sha)),12)
        for mutate in (lambda y:y.update(candidate_sha='b'*40),
                       lambda y:y.update(complete=False),
                       lambda y:y['cases'].pop(),
                       lambda y:y['cases'].__setitem__(1,y['cases'][0]),
                       lambda y:y['cases'][0].update(recovered_records=0),
                       lambda y:y['cases'][0]['latency_by_type']['read'].update(count=1),
                       lambda y:y['cases'][0].update(ops_per_sec=1),
                       lambda y:y['storage'].update(transport='tcp'),
                       lambda y:y['cases'][4]['telemetry_delta'].update(commit_errors=1)):
            y=copy.deepcopy(x);mutate(y)
            with self.assertRaises(ValueError):validate_nvme(y,sha)
    def test_policy_is_not_approval(self):
        sha,x=self.fixture()
        rows=validate_nvme(x,sha)
        policy={'schema':1,'candidate_sha':sha,'policy_id':'test-only',
                'targets':[{k:r[k] for k in ('engine','distribution','read_ratio','pipeline')}|
                           {'min_ops_per_sec':1,'max_p99_ms':4} for r in rows]}
        self.assertTrue(all(r['pass'] for r in evaluate_policy(policy,rows,sha)))
        policy['targets'][0]['max_p99_ms']=2
        self.assertFalse(all(r['pass'] for r in evaluate_policy(policy,rows,sha)))
        policy['targets'].pop()
        with self.assertRaises(ValueError):evaluate_policy(policy,rows,sha)
    def test_policy_digest_binds_validated_snapshot(self):
        from unittest.mock import patch
        sha,x=self.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            nvme=root/'nvme.json';nvme.write_text(json.dumps(x))
            policy=root/'policy.json'
            p={'schema':1,'candidate_sha':sha,'policy_id':'test-only',
               'targets':[{k:r[k] for k in ('engine','distribution','read_ratio','pipeline')}|
                          {'min_ops_per_sec':1,'max_p99_ms':4} for r in x['cases']]}
            data=json.dumps(p).encode()
            policy.write_bytes(data)
            changed=copy.deepcopy(p);changed['targets'][0]['max_p99_ms']=2
            original=pathlib.Path.read_bytes
            reads=[]
            def replace_after_read(path):
                value=original(path)
                if path==policy:
                    reads.append(path)
                    if len(reads)==1:policy.write_text(json.dumps(changed))
                return value
            with patch.object(pathlib.Path,'read_bytes',replace_after_read):
                report=consolidate(sha,root,root/'soak.json',root,nvme,policy,0)
            gate=report['gates']['performance_targets']
            self.assertEqual(reads,[policy])
            self.assertEqual(gate['status'],'PASS')
            self.assertEqual(gate['policy_sha256'],hashlib.sha256(data).hexdigest())
            self.assertTrue(all(r['pass'] for r in gate['evidence']))
            self.assertFalse(report['release_authorized'])
            next_report=consolidate(sha,root,root/'soak.json',root,nvme,policy,0)
            next_gate=next_report['gates']['performance_targets']
            self.assertEqual(next_gate['status'],'FAIL')
            self.assertEqual(next_gate['policy_sha256'],sha256(policy))
            self.assertFalse(next_report['release_authorized'])
    def test_nvme_digest_binds_validated_snapshot_and_policy(self):
        from unittest.mock import patch
        sha,x=self.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            nvme=root/'nvme.json'
            data=json.dumps(x).encode()
            nvme.write_bytes(data)
            policy=root/'policy.json'
            policy.write_text(json.dumps({'schema':1,'candidate_sha':sha,'policy_id':'test-only',
                'targets':[{k:r[k] for k in ('engine','distribution','read_ratio','pipeline')}|
                           {'min_ops_per_sec':1,'max_p99_ms':4} for r in x['cases']]}))
            changed=copy.deepcopy(x)
            changed['cases'][0]['recovered_records']=0
            original=pathlib.Path.read_bytes
            reads=[]
            def replace_after_read(path):
                value=original(path)
                if path==nvme:
                    reads.append(path)
                    if len(reads)==1:nvme.write_text(json.dumps(changed))
                return value
            with patch.object(pathlib.Path,'read_bytes',replace_after_read):
                report=consolidate(sha,root,root/'soak.json',root,nvme,policy,0)
            self.assertEqual(reads,[nvme])
            content=report['gates']['nvme_content']
            performance=report['gates']['performance_targets']
            expected=hashlib.sha256(data).hexdigest()
            self.assertEqual(content['status'],'PASS')
            self.assertEqual(content['report_sha256'],expected)
            self.assertEqual(content['evidence'],x['cases'])
            self.assertEqual(performance['status'],'PASS')
            self.assertEqual(performance['nvme_sha256'],expected)
            self.assertFalse(report['release_authorized'])
            next_report=consolidate(sha,root,root/'soak.json',root,nvme,policy,0)
            self.assertEqual(next_report['gates']['nvme_content']['status'],'FAIL')
            self.assertNotIn('report_sha256',next_report['gates']['nvme_content'])
            self.assertEqual(next_report['gates']['performance_targets']['status'],'BLOCKED')
            self.assertNotIn('nvme_sha256',next_report['gates']['performance_targets'])
            self.assertFalse(next_report['release_authorized'])
    def test_full_scale_binds_both_snapshots(self):
        from unittest.mock import patch
        sha='a'*40
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            raw=root/'dataset-stress-results.json'
            wrapper=root/'full-scale-acceptance.json'
            dataset={'sha':sha,'complete':True}
            result={'complete':True}
            raw_bytes=json.dumps(dataset).encode()
            raw.write_bytes(raw_bytes)
            w={'candidate_sha':sha,'complete':True,'image_id':'sha256:'+'b'*64,
               'dataset_sha256':hashlib.sha256(raw_bytes).hexdigest(),'dataset_evidence':result}
            wrapper_bytes=json.dumps(w).encode()
            wrapper.write_bytes(wrapper_bytes)
            original=pathlib.Path.read_bytes
            for changed in (raw,wrapper):
                raw.write_bytes(raw_bytes)
                wrapper.write_bytes(wrapper_bytes)
                reads=[]
                def changing_read(path):
                    data=original(path)
                    reads.append(path)
                    if path==changed and reads.count(path)==1:
                        if path==raw:
                            raw.write_bytes(json.dumps(dict(dataset,complete=False)).encode())
                        else:
                            wrapper.write_bytes(json.dumps(dict(w,complete=False)).encode())
                    return data
                with patch.object(pathlib.Path,'read_bytes',changing_read),patch('release_gate.validate_report',return_value=result) as validate:
                    self.assertEqual(full_scale_evidence(root,sha,0),
                                     {'dataset':result,'report_sha256':hashlib.sha256(raw_bytes).hexdigest(),
                                      'wrapper_sha256':hashlib.sha256(wrapper_bytes).hexdigest()})
                    self.assertEqual(reads,[wrapper,raw])
                    validate.assert_called_once_with(dataset,sha,0)
                with self.assertRaises(ValueError):full_scale_evidence(root,sha,0)
    def test_missing_never_authorizes_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            result=consolidate('a'*40,root,root/'soak.json',root,root/'nvme.json',None,0)
            self.assertFalse(result['release_authorized'])
            self.assertFalse(result['technical_evidence_complete'])
            self.assertEqual(result['manual_approval'],'PENDING')
            self.assertEqual(result['gates']['dataset_20gib']['status'],'NOT_RUN')
            self.assertEqual(result['gates']['performance_targets']['status'],'PENDING')
if __name__=='__main__':unittest.main()

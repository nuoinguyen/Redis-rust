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
    def test_consolidate_hashes_validated_snapshot_and_reuses_identity(self):
        from unittest.mock import patch
        sha='a'*40
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            runtime=root/'v2-runtime-results.json'
            soak=root/'soak.json'
            image=root/'image';image.mkdir()
            summary=image/'summary.json'
            image_id='sha256:'+'b'*64
            initial={'sha':sha,'complete':True,'image_id':image_id,
                     'audited_archive_sha256':'c'*64,'audited_scan_sha256':'d'*64}
            img={'status':'PASS','image_id':image_id,'image_archive_sha256':'c'*64,
                 'scan_sha256':'d'*64}
            for path,obj in ((runtime,initial),(soak,initial),(summary,img)):
                path.write_text(json.dumps(obj))
            for name in ('scan.json','Dockerfile.effective','hardened-runtime-results.json'):
                (image/name).write_text('{}')
            hashes={str(p):sha256(p) for p in (runtime,soak,summary)}
            def validate_runtime(x):
                self.assertEqual(x,initial)
                runtime.write_text('{}')
                return x
            def validate_image(path,candidate):
                self.assertNotEqual(path,image)
                value=read_json(path/'summary.json')
                self.assertEqual(value,img)
                summary.write_text('{}')
                soak.write_text('{}')
                return value
            with patch('v2_release_gate.runtime',side_effect=validate_runtime),patch('v2_release_gate.mixed',side_effect=lambda x,n:x),patch('v2_release_gate.image_security',side_effect=validate_image):
                r=consolidate(sha,root,soak=soak,image=image)
            gates=r['gates']
            self.assertEqual(gates['runtime']['sha256'],{str(runtime):hashes[str(runtime)]})
            self.assertEqual(gates['audited_soak_identity'],{'status':'PASS','sha256':{
                str(soak):hashes[str(soak)],str(summary):hashes[str(summary)]}})
            self.assertNotEqual(sha256(runtime),hashes[str(runtime)])
            self.assertNotEqual(sha256(soak),hashes[str(soak)])
            self.assertNotEqual(sha256(summary),hashes[str(summary)])
            self.assertFalse(r['release_authorized'])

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
    def test_mixed_detail_rejects_inconsistent_worker_and_sample_evidence(self):
        mem={'limit_bytes':256*MIB,'swap_limit_bytes':0,'current_bytes':32*MIB,'peak_bytes':64*MIB,'events':{'oom':0,'oom_kill':0}}
        disk={'file_length_bytes':128*MIB,'allocated_file_bytes':96*MIB,'filesystem_available_bytes':2048*MIB}
        rows=[{'worker':w,'rounds':32,'operations':288,'max_ms':10,'total_ms':100,
               'revisions':list(range(17,33))} for w in range(4)]
        samples=[{'elapsed_seconds':t,**mem,'disk':copy.deepcopy(disk),'completed_rounds':[t//2]*4} for t in (30,60)]
        x={'evidence_schema':2,'memory_mib':256,'elapsed_seconds':65,'workers_result':rows,
           'operations':1152,'periodic_memory':samples,'initial_memory':mem.copy(),
           'before_kill_memory':mem.copy(),'initial_disk':disk.copy(),'before_kill_disk':disk.copy(),
           'after_restart_disk':disk.copy()}
        mixed_detail(x,60)
        variants=[
            lambda y:y.update(evidence_schema=1),
            lambda y:y.update(operations=1),
            lambda y:y['workers_result'][1].update(worker=0),
            lambda y:y['workers_result'][0].update(rounds=7),
            lambda y:y['workers_result'][0].update(max_ms=float('nan')),
            lambda y:y['workers_result'][0]['revisions'].__setitem__(0,1),
            lambda y:y['periodic_memory'][1]['completed_rounds'].__setitem__(0,14),
            lambda y:y['periodic_memory'][1]['completed_rounds'].__setitem__(1,33),
            lambda y:y['periodic_memory'][1]['disk'].update(allocated_file_bytes=-1),
            lambda y:y['periodic_memory'][1].update(peak_bytes=32*MIB),
            lambda y:y.update(elapsed_seconds=151),
        ]
        for mutate in variants:
            bad=copy.deepcopy(x);mutate(bad)
            with self.assertRaises(ValueError):mixed_detail(bad,60)
    def test_cross_format(self):
        for check in (dataset,ack,lambda x:mixed(x,15)):
            with self.assertRaises(ValueError):check({'storage_format':'v1'})
    def test_security_bound_json_reads_once_and_rejects_replacement(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            original=pathlib.Path.read_bytes
            for name in ('audit.json','scan.json','hardened-runtime-results.json'):
                path=root/name
                initial={'complete':True,'marker':name}
                data=json.dumps(initial).encode()
                path.write_bytes(data)
                expected=hashlib.sha256(data).hexdigest()
                reads=[]
                def replacing_read(p):
                    value=original(p)
                    if p==path:
                        reads.append(p)
                        if len(reads)==1:
                            p.write_bytes(json.dumps(dict(initial,complete=False)).encode())
                    return value
                with patch.object(pathlib.Path,'read_bytes',replacing_read):
                    self.assertEqual(bound_json(path,expected,name),initial)
                    self.assertEqual(reads,[path])
                with self.assertRaises(ValueError):
                    bound_json(path,expected,name)

    def test_security_content_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);sha='a'*40
            dep=root/'dep';dep.mkdir()
            raw={'vulnerabilities':{'count':0,'found':False,'list':[]},'warnings':{}}
            (dep/'audit.json').write_text(json.dumps(raw))
            summary={'candidate_sha':sha,'complete':True,'status':'PASS','vulnerabilities':0,'warnings':0,
                     'lock_sha256':'b'*64,'scanner_version':'cargo-audit 0.23.0','advisory_db_revision':'c'*40,
                     'audit_unix_seconds':1,'audit_sha256':sha256(dep/'audit.json'),'scanner_exit':0}
            (dep/'summary.json').write_text(json.dumps(summary))
            self.assertEqual(dependency_security(dep,sha)['status'],'PASS')
            report=consolidate(sha,root,dependency=dep)
            self.assertEqual(report['gates']['rustsec_content']['status'],'PASS')
            self.assertFalse(report['release_authorized'])
            raw['warnings']={'unmaintained':[{}]}
            (dep/'audit.json').write_text(json.dumps(raw))
            self.assertEqual(consolidate(sha,root,dependency=dep)['gates']['rustsec_content']['status'],'FAIL')
            summary.update(status='REVIEW_REQUIRED',warnings=1,audit_sha256=sha256(dep/'audit.json'))
            (dep/'summary.json').write_text(json.dumps(summary))
            self.assertEqual(consolidate(sha,root,dependency=dep)['gates']['rustsec_content']['status'],'REVIEW_REQUIRED')

    def test_image_security_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);sha='a'*40
            image_id='sha256:'+'b'*64;layer='sha256:'+'c'*64
            def save(name,value):(root/name).write_text(json.dumps(value))
            runtime={'sha':sha,'complete':True,'storage_format':'v2','image_id':image_id,
                     'verified_records':2,'read_only_root':True,'secret_read_only':True,'password_in_environment':False,
                     'uid':10001,'memory_limit_bytes':2048*MIB,'memory_plan_mib':544,'active_slots':8,'host_binding':'127.0.0.1'}
            save('hardened-runtime-results.json',runtime)
            (root/'Dockerfile.effective').write_text('fixture recipe')
            raw={'SchemaVersion':2,'ArtifactType':'container_image','Metadata':{'ImageID':image_id,'DiffIDs':[layer],
                 'ImageConfig':{'rootfs':{'diff_ids':[layer]}},'OS':{'Family':'debian'}},
                 'Results':[{'Class':'os-pkgs','Packages':[{'Name':'libc6'}]}]}
            save('scan.json',raw)
            summary={'candidate_sha':sha,'complete':True,'storage_format':'v2','runtime_variant':'original',
                     'scanner_version':trivy.VERSION,'image_id':image_id,'archive_identity':{'config_id':image_id,'diff_ids':[layer]},
                     **dict.fromkeys(('lock_sha256','scanner_sha256','database_sha256','image_archive_sha256'),'d'*64),
                     'dockerfile_sha256':sha256(root/'Dockerfile.effective'),'effective_dockerfile_sha256':sha256(root/'Dockerfile.effective'),
                     'runtime_regression_sha256':sha256(root/'hardened-runtime-results.json'),'scan_sha256':sha256(root/'scan.json'),
                     'database_checked_at':'2026-12-10T00:00:00+00:00','database':{'UpdatedAt':'2026-12-10T00:00:00Z'},
                     'database_age_seconds':0,'triage':trivy.triage_findings(raw),**trivy.validate_scan(raw,image_id)}
            save('summary.json',summary)
            self.assertEqual(image_security(root,sha)['status'],'PASS')
            for key,value in [('storage_format','v1'),('runtime_variant','debian-security-upgrade'),('scan_sha256','e'*64)]:
                bad=copy.deepcopy(summary);bad[key]=value;save('summary.json',bad)
                with self.assertRaises(ValueError):image_security(root,sha)
            save('summary.json',summary)
            runtime['image_id']='sha256:'+'f'*64;save('hardened-runtime-results.json',runtime)
            summary['runtime_regression_sha256']=sha256(root/'hardened-runtime-results.json');save('summary.json',summary)
            with self.assertRaises(ValueError):image_security(root,sha)

    def test_audited_soak_failure_never_publishes_unbound_success(self):
        from unittest.mock import patch
        import audited_soak as runner
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);output=root/'soak.json';sha='a'*40
            with patch.object(runner,'qualify',side_effect=ValueError('archive mismatch')):
                with self.assertRaises(ValueError):runner.run(sha,123,root,output)
            failure=json.loads(output.read_text())
            self.assertFalse(failure['complete'])
            self.assertEqual(failure['error'],'archive mismatch')
            original=output.read_bytes()
            with self.assertRaises(ValueError):runner.run(sha,123,root,output)
            self.assertEqual(output.read_bytes(),original)
    def test_soak_publication_never_replaces_existing_evidence(self):
        import audited_soak as runner
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);output=root/'soak.json'
            legacy=output.with_suffix('.binding.tmp')
            legacy.write_bytes(b'other producer')
            runner.publish(output,{'complete':True})
            original=output.read_bytes()
            with self.assertRaises(FileExistsError):runner.publish(output,{'complete':False})
            self.assertEqual(output.read_bytes(),original)
            self.assertEqual(legacy.read_bytes(),b'other producer')
            output.unlink()
            def concurrent(*args):
                output.write_bytes(original)
                raise ValueError('injected execution failure')
            with patch.object(runner,'qualify',side_effect=concurrent):
                with self.assertRaisesRegex(ValueError,'injected execution failure'):
                    runner.run('a'*40,123,root,output)
            self.assertEqual(output.read_bytes(),original)
            failed=root/'serialization.json'
            with self.assertRaises(ValueError):runner.publish(failed,{'value':float('nan')})
            self.assertFalse(failed.exists())
            self.assertEqual(sorted(p.name for p in root.iterdir()),['soak.binding.tmp','soak.json'])
    def test_soak_raw_lineage_rejects_modified_reports_and_failed_jobs(self):
        from unittest.mock import patch
        from collect_v2_evidence import verify_soak_lineage
        from audited_soak import bind_report
        import hashlib
        sha='a'*40;image_id='sha256:'+'b'*64
        summary={'image_id':image_id,'image_archive_sha256':'c'*64,'scan_sha256':'d'*64}
        raw={'sha':sha,'image_id':image_id,'complete':True,'operations':123}
        jobs=[{'name':'audited-soak','status':'completed','conclusion':'success',
               'steps':[{'name':'Run isolated soak on retained scanned image','conclusion':'success'}]}]
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);raw_path=root/'raw.json';bound_path=root/'bound.json'
            raw_path.write_text(json.dumps(raw))
            # Schema checks have independent tests; isolate the binding contract.
            with patch('audited_soak.mixed'):
                bound=bind_report(raw,summary,sha,42,hashlib.sha256(raw_path.read_bytes()).hexdigest())
                bound_path.write_text(json.dumps(bound))
                verify_soak_lineage(bound_path,raw_path,summary,sha,42,jobs)
                for mutate in ({'operations':124},{'raw_sha256':'e'*64},{'audit_run_id':43}):
                    bound_path.write_text(json.dumps(dict(bound,**mutate)))
                    with self.assertRaises(ValueError):verify_soak_lineage(bound_path,raw_path,summary,sha,42,jobs)
                bound_path.write_text(json.dumps(bound))
                failed=[dict(jobs[0],conclusion='failure')]
                with self.assertRaises(ValueError):verify_soak_lineage(bound_path,raw_path,summary,sha,42,failed)
                raw_path.write_text(json.dumps(dict(raw,operations=999)))
                with self.assertRaises(ValueError):verify_soak_lineage(bound_path,raw_path,summary,sha,42,jobs)
                with self.assertRaises(ValueError):bind_report(dict(raw,audit_run_id=42),summary,sha,42,'e'*64)
    def test_collector_rejects_duplicate_and_nonstandard_json_evidence(self):
        from collect_v2_evidence import strict_json
        self.assertEqual(strict_json(b'{"findings":[{"id":"fixture"}],"complete":true}'),
                         {'findings':[{'id':'fixture'}],'complete':True})
        for raw in (b'{"complete":false,"complete":true}',
                    b'{"findings":[{"disposition":"WAIVED","disposition":"PENDING_REVIEW"}]}',
                    b'{"x":1,"x":1}'):
            with self.assertRaisesRegex(ValueError,'duplicate evidence field'):
                strict_json(raw)
        for raw in (b'{"x":NaN}',b'{"x":Infinity}',b'{"x":-Infinity}'):
            with self.assertRaisesRegex(ValueError,'invalid evidence constant'):
                strict_json(raw)
    def test_collector_advisory_register_reconstructs_exact_scan(self):
        from unittest.mock import patch
        from collect_v2_evidence import verify_advisory_register
        sha='a'*40
        expected={'candidate_sha':sha,'image_id':'sha256:'+'b'*64,
                  'scan_sha256':'c'*64,'findings_count':1,
                  'findings':[{'advisory':'CVE-fixture','disposition':'PENDING_REVIEW'}],
                  'security_approval':'PENDING','release_authorized':False}
        steps=[{'name':'Build exact-candidate advisory review register','status':'completed','conclusion':'success'}]
        jobs=[{'name':'image','status':'completed','conclusion':'failure','steps':steps}]
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);raw=root/'scan.json';raw.write_bytes(b'fixture scan')
            artifact=root/'v2-advisory-register.json'
            artifact.write_text(json.dumps(expected))
            with patch('v2_release_gate.image_security',return_value={'fixture':True}),patch('runtime_candidate_security_register.register',return_value=expected) as rebuild:
                result=verify_advisory_register(root,root,sha,jobs)
                rebuild.assert_called_once_with(b'fixture scan',{'fixture':True},sha)
                self.assertEqual(result['status'],'PASS')
                self.assertEqual(result['security_approval'],'PENDING')
                for changed in ({'findings':[]},{'findings_count':0},{'release_authorized':True},
                                {'security_approval':'APPROVED'},{'candidate_sha':'d'*40},
                                {'findings':[{'advisory':'CVE-fixture','disposition':'WAIVED'}]}):
                    artifact.write_text(json.dumps(dict(expected,**changed)))
                    with self.assertRaisesRegex(ValueError,'reconstructed advisory register'):
                        verify_advisory_register(root,root,sha,jobs)
                artifact.write_text(json.dumps(expected).replace('"disposition": "PENDING_REVIEW"', '"disposition": "WAIVED", "disposition": "PENDING_REVIEW"'))
                with self.assertRaisesRegex(ValueError,'duplicate evidence field'):
                    verify_advisory_register(root,root,sha,jobs)
                artifact.write_text(json.dumps(expected))
                failed=[dict(jobs[0],steps=[dict(steps[0],conclusion='failure')])]
                with self.assertRaises(ValueError):verify_advisory_register(root,root,sha,failed)
                artifact.unlink()
                with self.assertRaises(FileNotFoundError):verify_advisory_register(root,root,sha,jobs)
    def test_collector_runtime_inventory_reconstruction(self):
        from unittest.mock import patch
        import json,hashlib
        from collect_v2_evidence import verify_runtime_inventory
        steps=[{'name':name,'status':'completed','conclusion':'success'} for name in
               ('Qualify retained archive for isolated soak','Distroless experiment image inventory')]
        jobs=[{'name':'image','status':'completed','conclusion':'failure','steps':steps}]
        expected={'experiment':{'image_id':'sha256:'+'a'*64},
                  'runtime_inventory':{'known_shell_paths_absent':True,
                      'cargo_build_inventory':{'status':'BUILD_OBSERVED','unique_packages':7}}}
        sbom=b'{"bomFormat":"CycloneDX"}\n'
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            report=root/'runtime-experiment.json';artifact=root/'runtime-sbom.cdx.json'
            report.write_text(json.dumps(expected));artifact.write_bytes(sbom)
            with patch('runtime_experiment.generate',return_value=(expected,sbom)):
                out=verify_runtime_inventory(root,root,'b'*40,jobs)
                self.assertEqual(out['status'],'PASS')
                self.assertEqual(out['sbom_sha256'],hashlib.sha256(sbom).hexdigest())
                self.assertEqual(out['observed_cargo_packages'],7)
                artifact.write_bytes(sbom+b' ')
                with self.assertRaises(ValueError):verify_runtime_inventory(root,root,'b'*40,jobs)
                artifact.write_bytes(sbom)
                altered=copy.deepcopy(expected);altered['runtime_inventory']['cargo_build_inventory']['unique_packages']=8
                report.write_text(json.dumps(altered))
                with self.assertRaises(ValueError):verify_runtime_inventory(root,root,'b'*40,jobs)
                report.write_text(json.dumps(expected))
                failed=copy.deepcopy(jobs);failed[0]['steps'][1]['conclusion']='failure'
                with self.assertRaises(ValueError):verify_runtime_inventory(root,root,'b'*40,failed)
    def test_collector_download_isolated_until_success(self):
        from unittest.mock import patch
        import subprocess
        from collect_v2_evidence import download
        with tempfile.TemporaryDirectory() as tmp:
            dest=pathlib.Path(tmp)/'evidence';issues=[]
            def partial(args,**kwargs):
                root=pathlib.Path(args[-1])
                (root/'summary.json').write_text('partial')
                raise subprocess.CalledProcessError(1,args)
            with patch('collect_v2_evidence.command',side_effect=partial):
                download('owner/repo',1,'audit',dest,issues)
            self.assertFalse((dest/'summary.json').exists())
            self.assertEqual(len(issues),1)
            def success(args,**kwargs):
                root=pathlib.Path(args[-1])
                (root/'summary.json').write_text('valid')
                (root/'logs').mkdir()
                (root/'logs'/'runtime.log').write_text('log')
            with patch('collect_v2_evidence.command',side_effect=success):
                download('owner/repo',1,'audit',dest,issues)
                self.assertEqual((dest/'summary.json').read_text(),'valid')
                self.assertTrue((dest/'logs'/'runtime.log').is_file())
                download('owner/repo',1,'audit',dest,issues)
            self.assertEqual(len(issues),2)
            self.assertEqual((dest/'summary.json').read_text(),'valid')
    def test_collector_rejects_wrong_run_and_missing_backup_steps(self):
        from collect_v2_evidence import select_ci,backup_steps,STEPS
        repo='owner/repo';sha='a'*40
        row={'id':1,'head_sha':sha,'event':'push','head_repository':{'full_name':repo},
             'path':'.github/workflows/ci.yml','status':'completed','conclusion':'success'}
        newer=dict(row,id=2,status='in_progress',conclusion=None)
        self.assertEqual(select_ci([row,newer],repo,sha),newer)
        self.assertIsNone(select_ci([dict(row,head_sha='b'*40)],repo,sha))
        with self.assertRaises(ValueError):select_ci([dict(row,path='.github/workflows/other.yml')],repo,sha)
        with self.assertRaises(ValueError):select_ci([dict(row,head_repository={'full_name':'other/repo'})],repo,sha)
        job={'name':'test','steps':[{'name':n,'conclusion':'success'} for n in STEPS]}
        backup_steps([job])
        job['steps'][0]['conclusion']='skipped'
        with self.assertRaises(ValueError):backup_steps([job])
    def test_audit_execution_distinguishes_review_required_from_error(self):
        from collect_v2_evidence import audit_job_observation
        name='image';step='scan'
        for content,conclusion in (('PASS','success'),('REVIEW_REQUIRED','failure')):
            job={'name':name,'status':'completed','conclusion':conclusion,
                 'steps':[{'name':step,'status':'completed','conclusion':conclusion}]}
            value=audit_job_observation([job],name,step,content)
            self.assertEqual(value['status'],'PASS')
            self.assertEqual(value['audit_content_status'],content)
            for field,value in (('status','in_progress'),('conclusion','cancelled')):
                with self.assertRaises(ValueError):
                    audit_job_observation([dict(job,**{field:value})],name,step,content)
            for bad in ([],[job,job],[dict(job,steps=[])],
                        [dict(job,steps=[dict(job['steps'][0],status='in_progress')])],
                        [dict(job,steps=[dict(job['steps'][0],conclusion='skipped')])]):
                with self.assertRaises(ValueError):audit_job_observation(bad,name,step,content)
            for invalid in ('FAIL','NOT_RUN','BLOCKED'):
                with self.assertRaises(ValueError):audit_job_observation([job],name,step,invalid)
            other='REVIEW_REQUIRED' if content=='PASS' else 'PASS'
            with self.assertRaises(ValueError):audit_job_observation([job],name,step,other)
    def test_closure_checklist_never_inherits_approval(self):
        from v2_closure_checklist import evaluate,FUNCTIONAL,SECURITY,PHYSICAL,EXTERNAL,MANUAL
        from collect_v2_evidence import first_attempt
        self.assertTrue(first_attempt({'run_attempt':1}))
        for x in ({},{'run_attempt':2},{'run_attempt':True},{'run_attempt':'1'}):
            self.assertFalse(first_attempt(x))
        r={'candidate_sha':'a'*40,'release_authorized':False,
           'gates':{k:{'status':'PASS'} for k in FUNCTIONAL+SECURITY+PHYSICAL},
           'external_gates':dict.fromkeys(EXTERNAL+MANUAL,'PASS'),'collection_errors':[]}
        out=evaluate(r)
        self.assertEqual(out['status'],'TECHNICAL_CONTENT_READY_FOR_REVIEW')
        self.assertFalse(out['release_authorized'])
        self.assertEqual(out['groups']['manual']['gates'],dict.fromkeys(MANUAL,'PENDING'))
        self.assertTrue(out['technical_content_ready_for_review'])
        del r['gates']['nvme']
        self.assertEqual(evaluate(r)['status'],'BLOCKED_OR_INCOMPLETE')
        r['gates']['nvme']={'status':'PASS'}
        r['external_gates']['ci_provenance']='BLOCKED_ATTEMPT'
        self.assertFalse(evaluate(r)['technical_content_ready_for_review'])
        r['external_gates']['ci_provenance']='PASS'
        r['gates']['image_scan_content']={'status':'REVIEW_REQUIRED'}
        self.assertFalse(evaluate(r)['technical_content_ready_for_review'])
        r['gates']['image_scan_content']={'status':'PASS'}
        r['collection_errors']=[{'error':'artifact missing'}]
        self.assertFalse(evaluate(r)['technical_content_ready_for_review'])
        r['collection_errors']=[]
        r['gates']['candidate_input_identity']={'status':'FAIL'}
        self.assertEqual(evaluate(r)['status'],'CONTENT_FAILURE')
        r['gates']['candidate_input_identity']={'status':'UNKNOWN_STATUS'}
        with self.assertRaises(ValueError):evaluate(r)
        r['release_authorized']=True
        with self.assertRaises(ValueError):evaluate(r)
    def test_native_executable_identity_binds_all_cases(self):
        candidate='a'*64;redis='b'*64
        def row(engine,h):
            return {'engine':engine,'started_executable_sha256':h,'restarted_executable_sha256':h}
        x={'binary_sha256':candidate,'host':{'redis_sha256':redis},
           'cases':[row(ENGINES[0],redis),row('rustcache-v2-disk',candidate)],
           'tuning_cases':[row('rustcache-v2-hybrid',candidate)]}
        native_executable_identity(x)
        for group,index,field in [('cases',0,'started_executable_sha256'),('cases',1,'restarted_executable_sha256'),('tuning_cases',0,'restarted_executable_sha256')]:
            bad=copy.deepcopy(x);bad[group][index][field]='c'*64
            with self.assertRaises(ValueError):native_executable_identity(bad)
        bad=copy.deepcopy(x);del bad['cases'][0]['started_executable_sha256']
        with self.assertRaises(KeyError):native_executable_identity(bad)
    def test_full_scale_dataset_python_preserves_assertions(self):
        import os, subprocess
        from full_scale import dataset_python
        with tempfile.TemporaryDirectory() as tmp:
            env=dict(os.environ,PYTHONOPTIMIZE='1',PYTHONPATH=tmp)
            # Run a real child; optimized Python would silently succeed.
            result=subprocess.run([*dataset_python(),'-c',
                'assert __debug__; assert False, "workload assertion sentinel"'],
                env=env,capture_output=True,text=True,timeout=10)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('AssertionError: workload assertion sentinel',result.stderr)
            result=subprocess.run([*dataset_python(),'-c',
                'import sys; assert sys.flags.ignore_environment; assert sys.flags.optimize == 0'],
                env=env,capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
    def test_full_scale_rejects_image_mismatch_and_cleanup_failure(self):
        from unittest.mock import patch
        sha='a'*40;image_id='sha256:'+'b'*64
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);raw=root/'dataset-stress-results.json';wrapper=root/'full-scale-acceptance.json'
            result={'complete':True}
            x={'sha':sha,'image_id':image_id,'image_revision':sha}
            raw.write_text(json.dumps(x))
            w={'candidate_sha':sha,'complete':True,'storage_format':'v2','image_id':image_id,
               'dataset_sha256':sha256(raw),'dataset_evidence':result,
               'audited_archive_sha256':'c'*64,'audited_scan_sha256':'d'*64}
            wrapper.write_text(json.dumps(w))
            with patch('v2_release_gate.validate_report',return_value=result):
                self.assertEqual(full_scale(root,sha,0),w)
                for field,value in [('image_id','sha256:'+'e'*64),('image_revision','f'*40)]:
                    raw.write_text(json.dumps(dict(x,**{field:value})))
                    wrapper.write_text(json.dumps(dict(w,dataset_sha256=sha256(raw))))
                    with self.assertRaises(ValueError):full_scale(root,sha,0)
                raw.write_text(json.dumps(x))
                bad=dict(w);del bad['audited_archive_sha256']
                wrapper.write_text(json.dumps(bad))
                with self.assertRaises(KeyError):full_scale(root,sha,0)
    def test_full_scale_validates_the_hashed_snapshot(self):
        from unittest.mock import patch
        sha='a'*40;image_id='sha256:'+'b'*64
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);raw=root/'dataset-stress-results.json'
            wrapper=root/'full-scale-acceptance.json'
            result={'complete':True}
            x={'sha':sha,'image_id':image_id,'image_revision':sha}
            raw.write_text(json.dumps(x))
            w={'candidate_sha':sha,'complete':True,'storage_format':'v2','image_id':image_id,
               'dataset_sha256':sha256(raw),'dataset_evidence':result,
               'audited_archive_sha256':'c'*64,'audited_scan_sha256':'d'*64}
            wrapper.write_text(json.dumps(w))
            original=pathlib.Path.read_bytes
            reads=[]
            def changing_read(path):
                data=original(path)
                if path==raw:
                    reads.append(path)
                    # Simulate a replacement after the first read.
                    if len(reads)==1:raw.write_text(json.dumps(dict(x,image_revision='f'*40)))
                return data
            with patch.object(pathlib.Path,'read_bytes',changing_read),patch('v2_release_gate.validate_report',return_value=result) as validate:
                self.assertEqual(full_scale(root,sha,0),w)
                self.assertEqual(len(reads),1)
                validate.assert_called_once_with(x,sha,0,'v2')
            # The next verification must reject the changed bytes.
            with self.assertRaises(ValueError):full_scale(root,sha,0)
    def test_same_audited_image_soak_binding(self):
        image={'image_id':'sha256:'+'a'*64,'image_archive_sha256':'b'*64,'scan_sha256':'c'*64}
        soak={'image_id':image['image_id'],'audited_archive_sha256':'b'*64,'audited_scan_sha256':'c'*64}
        match_soak_image(soak,image)
        for k,v in [('image_id','sha256:'+'d'*64),('audited_archive_sha256','d'*64),('audited_scan_sha256','d'*64)]:
            with self.assertRaises(ValueError):match_soak_image(dict(soak,**{k:v}),image)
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

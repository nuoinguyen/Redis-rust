"""Run the frozen native NVMe matrix with externally supplied performance targets.

Native executable provenance is deliberately separate from the retained
physical image; no production data, no automatic release approval.
"""
import argparse,hashlib,json,math,os,pathlib,re,signal,subprocess,sys,unittest,tempfile,time
from runtime_prune_full_scale import SHA,require,cmd,require_assertions,dataset_python,hashfile,load,read_report_bytes,strict_report_json,report_snapshot

ENGINES=('redis-aof-always','rustcache-disk','rustcache-hybrid','rustcache-v2-disk','rustcache-v2-hybrid')
PROFILES=(('hot80',.95),('uniform',.50))
PIPELINES=(1,16)
FIELDS=('engine','distribution','read_ratio','pipeline')
TARGET_FIELDS=('min_ops_per_sec','max_p99_ms','max_allocated_to_payload_ratio')

def validate_targets(raw,expected_digest):
    require(re.fullmatch('[0-9a-f]{64}',expected_digest or '') is not None,'approved policy digest required')
    require(hashlib.sha256(raw).hexdigest()==expected_digest,'approved policy digest mismatch')
    x=strict_report_json(raw)
    require(type(x['schema']) is int and x['schema']==1 and x['candidate_sha']==SHA,'policy identity mismatch')
    require(isinstance(x['policy_id'],str) and bool(x['policy_id'].strip()),'missing policy ID')
    require(isinstance(x['targets'],list),'invalid targets')
    expected={(e,d,r,p) for e in ENGINES for d,r in PROFILES for p in PIPELINES}
    found=set()
    for row in x['targets']:
        require(type(row['pipeline']) is int and type(row['read_ratio']) in (int,float),'invalid case dimension')
        key=tuple(row[k] for k in FIELDS)
        require(key in expected and key not in found,'unexpected or duplicate policy case')
        found.add(key)
        for k in TARGET_FIELDS:
            v=row[k]
            require(type(v) in (int,float) and math.isfinite(v) and v>0,'invalid target: '+k)
    require(found==expected,'incomplete policy matrix')
    return x

def performance_diagnostics(policy,rows):
    # Call only after frozen hardware validation. Preserve every target
    # outcome instead of stopping at the first missed performance threshold.
    indexed={}
    for row in rows:
        key=tuple(row[k] for k in FIELDS)
        require(key not in indexed,'duplicate measured case')
        indexed[key]=row
    expected={tuple(t[k] for k in FIELDS) for t in policy['targets']}
    require(len(expected)==len(policy['targets']) and set(indexed)==expected,'diagnostic case coverage mismatch')
    results=[]
    for target in policy['targets']:
        key=tuple(target[k] for k in FIELDS);row=indexed[key]
        metrics={}
        for field,actual,minimum in (
            ('min_ops_per_sec',row['ops_per_sec'],True),
            ('max_p99_ms',row['latency']['p99_ms'],False),
            ('max_allocated_to_payload_ratio',row['allocated_to_payload_ratio'],False)):
            bound=target[field]
            require(type(actual) in (int,float) and math.isfinite(actual) and actual>=0,'invalid measured metric')
            require(type(bound) in (int,float) and math.isfinite(bound) and bound>0,'invalid threshold')
            passed=actual>=bound if minimum else actual<=bound
            metrics[field]={'measured':actual,'target':bound,'status':'PASS' if passed else 'FAIL'}
        results.append(dict(zip(FIELDS,key),metrics=metrics,
                            status='PASS' if all(m['status']=='PASS' for m in metrics.values()) else 'FAIL'))
    failed=sum(x['status']=='FAIL' for x in results)
    return {'cases':results,'passed_cases':len(results)-failed,'failed_cases':failed,
            'status':'FAIL' if failed else 'PASS'}

def native_process_group(argv,*,cwd,env,log,timeout,grace=10):
    """Own a fresh Linux process group, preserving its leader until cleanup.

    Handle SIGTERM/SIGINT while the workload is active; record cancellation
    rather than interrupting the launch or cleanup of the child. Only
    inherited group members are covered, not arbitrary detached sessions.
    """
    require(sys.platform=='linux','native process isolation requires Linux')
    require(timeout>0 and 0<=grace<=30,'invalid process timeout')
    pending=[]
    def on_signal(signum,frame):
        if not pending:pending.append(signum)
    def check_cancel():
        if pending:raise InterruptedError('native workload cancelled by signal '+str(pending[0]))
    previous={}
    try:
        for sig in (signal.SIGTERM,signal.SIGINT):
            previous[sig]=signal.signal(sig,on_signal)
        check_cancel()
        p=subprocess.Popen(argv,cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            deadline=time.monotonic()+timeout
            while True:
                check_cancel()
                result=os.waitid(os.P_PID,p.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                if result is not None:break
                if time.monotonic()>=deadline:raise subprocess.TimeoutExpired(argv,timeout)
                time.sleep(min(.1,max(0,deadline-time.monotonic())))
            check_cancel()
            require(not group_live_members(p.pid),'native workload left live group members')
        except BaseException:
            try:
                try:os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                deadline=time.monotonic()+grace
                while group_live_members(p.pid) and time.monotonic()<deadline:time.sleep(.05)
            finally:
                try:
                    try:os.killpg(p.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    deadline=time.monotonic()+10
                    while group_live_members(p.pid) and time.monotonic()<deadline:time.sleep(.05)
                    require(not group_live_members(p.pid),'native process group did not terminate after SIGKILL')
                finally:p.wait(timeout=30)
            raise
        code=p.wait(timeout=30)
        check_cancel()
        if code:raise subprocess.CalledProcessError(code,argv)
    finally:
        for sig,handler in previous.items():signal.signal(sig,handler)

def group_live_members(pgid):
    members=[]
    for entry in pathlib.Path('/proc').iterdir():
        if not entry.name.isdecimal():continue
        try:
            # comm may contain spaces or parentheses; fields after final
            # closing parenthesis start at state, ppid, pgrp, session.
            fields=(entry/'stat').read_text().rsplit(')',1)[1].split()
        except (FileNotFoundError,ProcessLookupError):continue
        # Zombies are not running or holding listeners/files open.
        if int(fields[2])==pgid and int(fields[3])==pgid and fields[0] not in ('Z','X','x'):
            members.append(int(entry.name))
    return sorted(members)

def finalize_native(report,root,output):
    cleanup_error=None
    try:
        remaining=sorted(x.name for x in root.iterdir())
        report['data_root_remaining_entries']=remaining
        require(not remaining,'benchmark data root not cleaned; inspect manually')
        report['resource_cleanup']='PASS'
    except Exception as exc:
        cleanup_error=str(exc)
        report.update(complete=False,native_nvme='FAIL',resource_cleanup='FAIL',cleanup_error=cleanup_error)
    # Retain original execution/policy error while recording cleanup failure.
    with (output/'native-acceptance.json').open('x') as f:json.dump(report,f,indent=2,allow_nan=False)
    if cleanup_error:raise RuntimeError(cleanup_error)

def review_native(root,raw_policy,expected_digest,hardware_validator,policy_validator):
    require_assertions()
    policy=validate_targets(raw_policy,expected_digest)
    require(root.is_dir() and not root.is_symlink(),'invalid native evidence root')
    require((root/'matrix').is_dir() and not (root/'matrix').is_symlink(),'invalid matrix directory')
    wrapper_path=root/'native-acceptance.json'
    matrix_path=root/'matrix'/'v2-nvme-matrix.json'
    supplied_policy=root/'approved-policy.json'
    for p in (wrapper_path,matrix_path,supplied_policy):
        require(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=16*1024*1024,'invalid native evidence file')
    require(read_report_bytes(supplied_policy)==raw_policy,'submitted policy differs from independently approved policy')
    wrapper,wrapper_hash=report_snapshot(wrapper_path)
    data,matrix_hash=report_snapshot(matrix_path)
    def same(key,value):
        require(type(wrapper[key]) is type(value) and wrapper[key]==value,'native wrapper mismatch: '+key)
    for key,value in {'candidate_sha':SHA,'status':'EXPERIMENT_ONLY','complete':True,'release_authorized':False,
                      'native_nvme':'PASS','performance_targets':'PASS','policy_sha256':expected_digest,
                      'policy_id':policy['policy_id'],'data_root_remaining_entries':[]}.items():same(key,value)
    require(not any(k in wrapper for k in ('error','cleanup_error','cleanup_errors')),'native wrapper reports errors')
    same('matrix_sha256',matrix_hash)
    rows=hardware_validator(data,SHA)
    same('base_cases',len(rows));same('tuning_cases',len(data['tuning_cases']))
    same('native_binary_sha256',data['binary_sha256']);same('redis_sha256',data['host']['redis_sha256'])
    same('storage_before',data['storage']);same('storage_after',data['storage'])
    diagnostics=performance_diagnostics(policy,rows)
    same('performance_diagnostics',diagnostics)
    same('resource_cleanup','PASS')
    require(diagnostics['status']=='PASS','performance diagnostic failed')
    policy_validator(policy,rows,SHA)
    return {'candidate_sha':SHA,'native_wrapper_sha256':wrapper_hash,'matrix_sha256':matrix_hash,
            'policy_sha256':expected_digest,'policy_id':policy['policy_id'],
            'native_binary_sha256':data['binary_sha256'],'redis_sha256':data['host']['redis_sha256'],
            'base_cases':len(rows),'tuning_cases':len(data['tuning_cases']),
            'native_evidence_verification':'PASS','performance_targets':'PASS','performance_diagnostics':diagnostics,
            'hardware_execution_attestation':'NOT_VERIFIED','complete':True,'release_authorized':False,
            'scope':'native content validation only; not hardware attestation or audited container binary equivalence'}

def run_review(a):
    candidate=a.candidate.resolve(strict=True)
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and
            not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),'frozen checkout not clean')
    require(not a.review_result.is_symlink(),'symlink evidence root')
    root=a.review_result.resolve(strict=True);output=a.output.resolve()
    require(not output.is_relative_to(root) and not output.is_relative_to(candidate),'review output must be separate')
    approved=a.policy.resolve(strict=True)
    require(not approved.is_relative_to(root),'approved policy must be independent of submitted evidence')
    sys.path[:0]=[str(candidate/'tests'),str(candidate/'tests/acceptance')]
    from v2_release_gate import hardware,policy
    result=review_native(root,read_report_bytes(approved),a.policy_sha256,hardware,policy)
    with output.open('x') as f:json.dump(result,f,indent=2,allow_nan=False)
    print('Native evidence content PASS; hardware origin and release approval remain external.')

def run(a):
    require_assertions()
    require(sys.platform=='linux' and a.dedicated_disposable_host,'dedicated Linux host required')
    candidate=a.candidate.resolve(strict=True);root=a.data_root.resolve(strict=True)
    require(root.is_dir(),'data root must exist')
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and
            not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),'frozen checkout not clean')
    output=a.output.resolve()
    require(not output.is_relative_to(candidate) and not root.is_relative_to(candidate),'benchmark data and evidence must be outside candidate checkout')
    require(not output.is_relative_to(root) and not root.is_relative_to(output),'benchmark data and evidence directories must be separate')
    policy_path=a.policy.resolve(strict=True)
    raw_policy=read_report_bytes(policy_path)
    policy=validate_targets(raw_policy,a.policy_sha256)
    sys.path[:0]=[str(candidate/'tests'),str(candidate/'tests/acceptance')]
    from nvme_matrix import storage_identity, V2_ENGINES, PROFILES as frozen_profiles, PIPELINES as frozen_pipelines
    from release_gate import CLIENTS,KEYS,SIZE,OPS
    from v2_release_gate import hardware,policy as validate_performance
    require((ENGINES,PROFILES,PIPELINES)==(V2_ENGINES,frozen_profiles,frozen_pipelines),'frozen matrix contract drift')
    output.mkdir(mode=0o700)
    report={'candidate_sha':SHA,'status':'EXPERIMENT_ONLY','complete':False,'release_authorized':False,
            'native_nvme':'NOT_RUN','performance_targets':'NOT_RUN','policy_sha256':a.policy_sha256,
            'policy_id':policy['policy_id'],'scope':'native source build on direct PCIe NVMe; not exact container image, hard memory cap, or power-loss acceptance'}
    try:
        (output/'approved-policy.json').write_bytes(raw_policy)
        before=storage_identity(root)
        report['storage_before']=before
        require(not any(root.iterdir()),'dedicated data root must be empty before benchmark')
        dest=output/'matrix'
        env={k:v for k,v in os.environ.items() if not k.startswith(('RUSTCACHE_','PYTHON'))}
        # Keep compiler version and Redis identity in the frozen raw report.
        # Do not silently compare an audited container binary to a native build.
        env['GITHUB_SHA']=SHA
        report['native_nvme']='RUNNING'
        with (output/'matrix.log').open('x') as log:
            native_process_group([*dataset_python(candidate/'tests/acceptance/nvme_matrix.py'),
                            '--repo',str(candidate),'--sha',SHA,'--experimental-v2',
                            '--data-root',str(root),'--output',str(dest),
                            '--clients',str(CLIENTS),'--keys',str(KEYS),'--value-bytes',str(SIZE),
                            '--operations',str(OPS)],cwd=candidate,env=env,log=log,timeout=14400)
        path=dest/'v2-nvme-matrix.json'
        data,matrix_hash=report_snapshot(path)
        rows=hardware(data,SHA)
        require(data['storage']==before==storage_identity(root),'benchmark storage changed')
        require(not any(root.iterdir()),'benchmark data root not cleaned')
        report.update(native_nvme='PASS',matrix_sha256=matrix_hash,native_binary_sha256=data['binary_sha256'],
                      redis_sha256=data['host']['redis_sha256'],base_cases=len(rows),tuning_cases=len(data['tuning_cases']),
                      storage_after=storage_identity(root))
        report['performance_targets']='RUNNING'
        report['performance_diagnostics']=performance_diagnostics(policy,rows)
        # The frozen policy remains authoritative. Preserve detailed failures
        # in the wrapper if it rejects the matrix.
        validate_performance(policy,rows,SHA)
        require(report['performance_diagnostics']['status']=='PASS','diagnostic disagrees with frozen policy')
        report.update(performance_targets='PASS',complete=True)
    except BaseException as exc:
        for key in ('native_nvme','performance_targets'):
            if report[key]=='RUNNING':report[key]='FAIL'
        report['error']=str(exc)
        raise
    finally:
        # On failure do not delete unidentified files or processes.
        finalize_native(report,root,output)

class Tests(unittest.TestCase):
    def fixture(self):
        # Synthetic values are ONLY for parser tests, not recommended targets.
        return {'schema':1,'candidate_sha':SHA,'policy_id':'synthetic-test',
                'targets':[dict(zip(FIELDS,(e,d,r,p)),min_ops_per_sec=1,
                                max_p99_ms=1,max_allocated_to_payload_ratio=1)
                           for e in ENGINES for d,r in PROFILES for p in PIPELINES]}
    def check(self,x):
        raw=json.dumps(x).encode()
        return validate_targets(raw,hashlib.sha256(raw).hexdigest())
    def test_native_review(self):
        raw=json.dumps(self.fixture()).encode();h=hashlib.sha256(raw).hexdigest()
        rows=[dict(zip(FIELDS,tuple(t[k] for k in FIELDS)),ops_per_sec=1,
                   latency={'p99_ms':1},allocated_to_payload_ratio=1) for t in self.fixture()['targets']]
        data={'cases':rows,'tuning_cases':[{}]*6,'binary_sha256':'a'*64,
              'host':{'redis_sha256':'b'*64},'storage':{'namespace':'nvme0n1'}}
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);(root/'matrix').mkdir()
            path=root/'matrix'/'v2-nvme-matrix.json';path.write_text(json.dumps(data))
            (root/'approved-policy.json').write_bytes(raw)
            w=root/'native-acceptance.json'
            wrapper={'candidate_sha':SHA,'status':'EXPERIMENT_ONLY','complete':True,'release_authorized':False,
                     'native_nvme':'PASS','performance_targets':'PASS','policy_sha256':h,'policy_id':'synthetic-test',
                     'data_root_remaining_entries':[],'matrix_sha256':hashfile(path),'base_cases':20,'tuning_cases':6,
                     'native_binary_sha256':'a'*64,'redis_sha256':'b'*64,
                     'storage_before':data['storage'],'storage_after':data['storage'],'resource_cleanup':'PASS',
                     'performance_diagnostics':performance_diagnostics(self.fixture(),rows)}
            w.write_text(json.dumps(wrapper))
            # Inject synthetic validators only for wrapper tests. The CLI
            # always imports the frozen real matrix and policy validators.
            hv=lambda value,sha:value['cases']
            pv=lambda policy,cases,sha:None
            result=review_native(root,raw,h,hv,pv)
            self.assertTrue(result['complete']);self.assertFalse(result['release_authorized'])
            self.assertEqual(result['hardware_execution_attestation'],'NOT_VERIFIED')
            for change in ({'complete':False},{'release_authorized':True},{'base_cases':19},
                           {'data_root_remaining_entries':['leftover']},{'storage_after':{}},
                           {'performance_targets':'FAIL'},{'cleanup_error':'failed'},{'matrix_sha256':'0'*64},
                           {'resource_cleanup':'FAIL'},{'performance_diagnostics':{}}):
                w.write_text(json.dumps(dict(wrapper,**change)))
                with self.assertRaises(ValueError):review_native(root,raw,h,hv,pv)
            w.write_text(json.dumps(wrapper))
            def failed_policy(*args):raise ValueError('target failed')
            with self.assertRaises(ValueError):review_native(root,raw,h,hv,failed_policy)
            (root/'approved-policy.json').write_bytes(raw+b' ')
            with self.assertRaises(ValueError):review_native(root,raw,h,hv,pv)
            (root/'approved-policy.json').write_bytes(raw)
            path.write_text(json.dumps(data)+' ')
            with self.assertRaises(ValueError):review_native(root,raw,h,hv,pv)
    def test_diagnostics(self):
        policy=self.fixture()
        rows=[dict(zip(FIELDS,tuple(t[k] for k in FIELDS)),ops_per_sec=1,
                   latency={'p99_ms':1},allocated_to_payload_ratio=1) for t in policy['targets']]
        self.assertEqual(performance_diagnostics(policy,rows)['passed_cases'],20)
        rows[0]['ops_per_sec']=0.5;rows[1]['latency']['p99_ms']=2;rows[2]['allocated_to_payload_ratio']=1.1
        out=performance_diagnostics(policy,rows)
        self.assertEqual((out['status'],out['failed_cases'],out['passed_cases']),('FAIL',3,17))
        self.assertEqual(out['cases'][0]['metrics']['min_ops_per_sec']['status'],'FAIL')
        self.assertEqual(out['cases'][1]['metrics']['max_p99_ms']['status'],'FAIL')
        self.assertEqual(out['cases'][2]['metrics']['max_allocated_to_payload_ratio']['status'],'FAIL')
        for bad in (rows[:-1],rows+[rows[0]]):
            with self.assertRaises(ValueError):performance_diagnostics(policy,bad)
    @unittest.skipUnless(sys.platform=='linux','Linux process group test')
    def test_process_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);marker=root/'child.pid'
            # Both parent and child ignore TERM; force the KILL fallback.
            child='import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)'
            source=('import pathlib,subprocess,sys,signal,time;'
                    'signal.signal(signal.SIGTERM,signal.SIG_IGN);'
                    'p=subprocess.Popen([sys.executable,"-c",'+repr(child)+']);'
                    'pathlib.Path('+repr(str(marker))+').write_text(str(p.pid));time.sleep(60)')
            with (root/'log').open('w') as log:
                with self.assertRaises(subprocess.TimeoutExpired):
                    native_process_group([sys.executable,'-c',source],cwd=root,env=os.environ,log=log,timeout=2,grace=.2)
                self.assertTrue(marker.exists())
                pid=int(marker.read_text());deadline=time.monotonic()+5
                while True:
                    try:state=(pathlib.Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()[0]
                    except FileNotFoundError:break
                    if state in ('Z','X','x'):break
                    self.assertLess(time.monotonic(),deadline,'child still live')
                    time.sleep(.05)
                native_process_group([sys.executable,'-c','pass'],cwd=root,env=os.environ,log=log,timeout=5)
                with self.assertRaises(subprocess.CalledProcessError):
                    native_process_group([sys.executable,'-c','raise SystemExit(7)'],cwd=root,env=os.environ,log=log,timeout=5)
                # A successful leader with a still-running descendant fails.
                orphan='import subprocess,sys;subprocess.Popen([sys.executable,"-c","import time;time.sleep(60)"])'
                with self.assertRaises(ValueError):
                    native_process_group([sys.executable,'-c',orphan],cwd=root,env=os.environ,log=log,timeout=5,grace=.1)
    @unittest.skipUnless(sys.platform=='linux','Linux process group signal test')
    def test_process_group_signal(self):
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);marker=root/'child.pid'
            child='import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)'
            source=('import pathlib,subprocess,sys,signal,time;'
                    'signal.signal(signal.SIGTERM,signal.SIG_IGN);'
                    'p=subprocess.Popen([sys.executable,"-c",'+repr(child)+']);'
                    'pathlib.Path('+repr(str(marker))+').write_text(str(p.pid));time.sleep(60)')
            unrelated=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],start_new_session=True)
            done=threading.Event()
            old=signal.getsignal(signal.SIGTERM)
            def interrupt():
                deadline=time.monotonic()+5
                while not done.is_set() and time.monotonic()<deadline:
                    if marker.exists() and marker.stat().st_size:
                        os.kill(os.getpid(),signal.SIGTERM)
                        return
                    done.wait(.02)
            thread=threading.Thread(target=interrupt)
            thread.start()
            try:
                with (root/'log').open('w') as log:
                    with self.assertRaisesRegex(InterruptedError,'signal 15'):
                        native_process_group([sys.executable,'-c',source],cwd=root,env=os.environ,log=log,timeout=10,grace=.1)
                self.assertEqual(signal.getsignal(signal.SIGTERM),old)
                self.assertIsNone(unrelated.poll())
                pid=int(marker.read_text())
                try:state=(pathlib.Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()[0]
                except FileNotFoundError:state='X'
                self.assertIn(state,('Z','X','x'))
            finally:
                done.set();thread.join(timeout=6)
                unrelated.terminate();unrelated.wait(timeout=5)
    def test_cleanup_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)/'data';root.mkdir()
            output=pathlib.Path(tmp)/'evidence';output.mkdir()
            report={'complete':True,'native_nvme':'PASS'}
            finalize_native(report,root,output)
            self.assertEqual(load(output/'native-acceptance.json')['resource_cleanup'],'PASS')
            (output/'native-acceptance.json').unlink()
            (root/'leftover').touch()
            with self.assertRaises(RuntimeError):finalize_native(report,root,output)
            saved=load(output/'native-acceptance.json')
            self.assertFalse(saved['complete'])
            self.assertEqual(saved['resource_cleanup'],'FAIL')
            self.assertTrue((root/'leftover').exists())
            (output/'native-acceptance.json').unlink()
            (root/'leftover').unlink();root.rmdir()
            with self.assertRaises(RuntimeError):finalize_native(report,root,output)
            self.assertEqual(load(output/'native-acceptance.json')['native_nvme'],'FAIL')
    def test_policy(self):
        self.assertEqual(len(self.check(self.fixture())['targets']),20)
        for change in ('missing','duplicate','boolean','negative','wrong_sha','nan','wrong_pipeline'):
            x=self.fixture()
            if change=='missing':x['targets'].pop()
            elif change=='duplicate':x['targets'].append(x['targets'][0])
            elif change=='boolean':x['targets'][0]['min_ops_per_sec']=True
            elif change=='negative':x['targets'][0]['max_p99_ms']=-1
            elif change=='wrong_sha':x['candidate_sha']='0'*40
            elif change=='nan':x['targets'][0]['max_p99_ms']=float('nan')
            elif change=='wrong_pipeline':x['targets'][0]['pipeline']=True
            with self.assertRaises(ValueError):self.check(x)
        with self.assertRaises(ValueError):validate_targets(json.dumps(self.fixture()).encode(),'0'*64)
        duplicate=json.dumps(self.fixture()).replace('"schema": 1','"schema": 0, "schema": 1',1).encode()
        with self.assertRaises(ValueError):validate_targets(duplicate,hashlib.sha256(duplicate).hexdigest())
if __name__=='__main__':
    require_assertions()
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','data-root','output','policy'):p.add_argument('--'+name,type=pathlib.Path)
    p.add_argument('--policy-sha256')
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--dedicated-disposable-host',action='store_true')
    mode.add_argument('--review-result',type=pathlib.Path)
    p.add_argument('--self-test',action='store_true')
    a=p.parse_args()
    if a.self_test:unittest.main(argv=[sys.argv[0]])
    elif None in (a.candidate,a.output,a.policy,a.policy_sha256):p.error('candidate, output, policy and approved policy SHA-256 required')
    elif a.review_result is not None:
        if a.data_root is not None:p.error('data root is not used in review mode')
        run_review(a)
    elif not a.dedicated_disposable_host or a.data_root is None:p.error('dedicated host and data root required for benchmark execution')
    else:run(a)

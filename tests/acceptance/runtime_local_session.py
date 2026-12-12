"""One local acceptance session, with explicit limits and durable stage results.

Sequential subprocesses reuse existing runners, never manufacture acceptance.
No paid infrastructure, automatic deployment, or removal of unknown resources.
"""
import argparse,json,os,pathlib,subprocess,sys
from runtime_prune_full_scale import SHA,PHYSICAL_IMAGE,cmd,require,require_assertions,report_snapshot
from runtime_local_acceptance import PROFILES,GIB,exact
from runtime_local_analysis import analyze,safe_read
from runtime_local_stability import DURATIONS,review as review_stability
from runtime_local_comparison_review import review as review_native
from runtime_local_quality import consolidate
from runtime_local_security_register import register

HERE=pathlib.Path(__file__).resolve().parent
STAGES=('dataset','stability','native','security_register')
ERRORS=(OSError,ValueError,TypeError,KeyError,IndexError,OverflowError,AttributeError)

def publish(path,value):
    tmp=path.with_suffix('.tmp')
    # Exclusive temporary file in a newly created private session directory.
    # Never reuse an existing session or overwrite an outside report.
    with tmp.open('x') as f:
        json.dump(value,f,indent=2,allow_nan=False);f.write('\n');f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)

def child(script,args,log_path):
    require(script in ('runtime_local_execution.py','runtime_local_stability.py',
                       'runtime_local_comparison.py'),'unknown local runner')
    with log_path.open('x') as log:
        # Each runner owns its own workload timeouts and cleanup checks.
        # No outer timeout that would bypass its cleanup supervisor.
        return subprocess.run([sys.executable,'-E','-B',str(HERE/script),*map(str,args)],
            stdout=log,stderr=subprocess.STDOUT,check=False).returncode

def classify_dataset(result,code,max_level):
    wanted=list(PROFILES)[:list(PROFILES).index(max_level)+1]
    completed=[r['level'] for r in result['results']]
    unexecuted=result['unexecuted_profiles']
    exact(completed+[r['level'] for r in unexecuted],wanted,'requested profile coverage')
    if code==0:
        exact(result['source_run_status'],'PASS_REQUESTED_PROFILES','dataset run state')
        exact(completed,wanted,'completed profiles')
        exact(unexecuted,[],'unexpected unexecuted profiles')
        return 'PASS_CONTENT'
    if code==2:
        exact(result['source_run_status'],'PARTIAL_OR_BLOCKED','dataset partial state')
        require(bool(unexecuted) and unexecuted[0]['status']=='SKIPPED_RESOURCE','missing resource skip')
        return 'BLOCKED_RESOURCE'
    raise ValueError('dataset process failed: '+str(code))

def run_stages(stages,execute,save):
    """Execute requested stages in order, stopping on the first blocker."""
    save(stages)
    for stage in stages:
        if stage['status']=='NOT_REQUESTED':continue
        require(stage['status']=='NOT_RUN','invalid initial stage')
        stage['status']='RUNNING';save(stages)
        try:
            result=execute(stage['name'])
            require(result['status'] in ('PASS_CONTENT','BLOCKED_RESOURCE'),
                    'invalid stage result')
            stage.update(result);save(stages)
            if stage['status']=='BLOCKED_RESOURCE':break
        except KeyboardInterrupt:
            stage.update(status='INTERRUPTED',error='operator interrupted; inspect resources')
            save(stages);break
        except Exception as exc:
            stage.update(status='FAIL',error=str(exc))
            save(stages);break
    return stages

def disjoint(a,b):
    require(not a.is_relative_to(b) and not b.is_relative_to(a),'workspace paths must be disjoint')

def run(a,launch=child):
    require_assertions()
    require(a.confirm_isolated_docker,'explicit isolated Docker confirmation required')
    require((a.native_data_root is not None)==a.confirm_isolated_local,
            'native comparison requires explicit root and isolation confirmation')
    require((a.build_source is None)==(a.build_sha is None),'build source and SHA must be paired')
    require(a.build_source is None or a.native_data_root is not None,'build source requires native comparison')
    require(0<=a.peak_tolerance_mib<=4,'invalid explicit dataset peak tolerance')
    require(60<=a.timeout_seconds<=14400,'invalid dataset timeout')
    candidate=a.candidate.resolve(strict=True)
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and
        not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),'frozen checkout not clean')
    output=a.output.resolve()
    tooling=HERE.parents[1]
    disjoint(output,candidate);disjoint(output,tooling)
    host=a.host_path.resolve(strict=True)
    retained=None
    if a.retained_evidence is not None:
        require(not a.retained_evidence.is_symlink(),'symlink retained evidence root')
        retained=a.retained_evidence.resolve(strict=True);disjoint(output,retained)
    native_root=None;build=None
    if a.native_data_root is not None:
        require(sys.platform=='linux','native comparison requires Linux')
        require(not a.native_data_root.is_symlink(),'symlink native data root')
        native_root=a.native_data_root.resolve(strict=True)
        require(native_root.is_dir() and not any(native_root.iterdir()),'native data root must be empty')
        for path in (output,candidate,tooling):disjoint(native_root,path)
        if retained is not None:disjoint(native_root,retained)
        if a.build_source is not None:
            build=a.build_source.resolve(strict=True)
            disjoint(output,build);disjoint(native_root,build)
            require(cmd(['git','rev-parse','HEAD'],cwd=build)==a.build_sha and
                not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=build),'build checkout not clean')
    output.mkdir(mode=0o700)
    report=dict(schema=2,scope='LOCAL_ACCEPTANCE_SESSION_ONLY',release_authorized=False,
        local_acceptance_authorized=False,candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
        requested_max_level=a.max_level,requested_stability_seconds=a.seconds,
        requested_peak_tolerance_mib=a.peak_tolerance_mib,
        native_requested=native_root is not None,
        requested_native_sha=(a.build_sha or SHA) if native_root is not None else None,
        requested_native_repeats=a.repeats if native_root is not None else None,status='INCOMPLETE',stages=[],
        caveat='Content validation only; no hardware attestation or independent human approval.')
    def save(rows):
        report['stages']=rows;publish(output/'session.json',report)
    stages=[dict(name=k,status='NOT_REQUESTED' if k=='native' and native_root is None else 'NOT_RUN')
            for k in STAGES]
    common=['--candidate',candidate,'--host-path',host,'--confirm-isolated-docker']
    if a.allow_emulation:common+=['--allow-emulation']
    dataset=output/'dataset';stability=output/'stability';native=output/'native'
    evidence=dataset/'verified'
    def execute(name):
        if name=='dataset':
            args=common+['--output',dataset,'--max-level',a.max_level,
                '--peak-tolerance-mib',a.peak_tolerance_mib,'--timeout-seconds',a.timeout_seconds]
            if retained is not None:args+=['--retained-evidence',retained]
            code=launch('runtime_local_execution.py',args,output/'dataset.log')
            require(code in (0,2),'dataset subprocess failed: '+str(code))
            result=analyze(dataset)
            exact(result['host_guard_reserve_bytes'],20*GIB,'session dataset host reserve')
            exact(result['environment']['peak_tolerance_mib'],a.peak_tolerance_mib,'session dataset tolerance')
            require(all(r['host_space_guard']['status']=='OBSERVED_ABOVE_RESERVE' for r in result['results']),
                    'missing dataset host guard observation')
            return dict(status=classify_dataset(result,code,a.max_level),exit_code=code,
                wrapper_sha256=result['wrapper_sha256'],completed_profiles=[r['level'] for r in result['results']])
        if name=='stability':
            # Re-verify the exact dataset-stage retained bundle, with live
            # provenance again. Do not fetch the same archives unnecessarily.
            code=launch('runtime_local_stability.py',['run',*common,'--output',stability,
                '--retained-evidence',evidence,'--seconds',a.seconds],output/'stability.log')
            require(code==0,'stability subprocess failed: '+str(code))
            result=review_stability(stability)
            exact(result['host_guard_reserve_bytes'],20*GIB,'session stability host reserve')
            exact(result['host_space_guard']['status'],'OBSERVED_ABOVE_RESERVE','stability host guard')
            exact(result['metrics']['duration_seconds'],a.seconds,'requested stability duration')
            return dict(status='PASS_CONTENT',exit_code=code,wrapper_sha256=result['wrapper_sha256'])
        if name=='native':
            args=['--candidate',candidate,'--data-root',native_root,'--output',native,
                '--confirm-isolated-local','--repeats',a.repeats]
            if build is not None:args+=['--build-source',build,'--build-sha',a.build_sha]
            code=launch('runtime_local_comparison.py',args,output/'native.log')
            require(code==0,'native subprocess failed: '+str(code))
            result=review_native(native)
            exact(result['candidate_sha'],a.build_sha if build is not None else SHA,'native build SHA')
            exact(result['requested_repeats'],a.repeats,'requested repeats')
            return dict(status='PASS_CONTENT',exit_code=code,wrapper_sha256=result['wrapper_sha256'])
        require(name=='security_register','unknown stage')
        raw,h=safe_read(dataset,['verified','producer','prune-experiment','derived-rescan.json'])
        value=register(raw,h)
        publish(output/'security-register.json',value)
        return dict(status='PASS_CONTENT',scan_sha256=h,
                    register_sha256=report_snapshot(output/'security-register.json')[1],findings_count=value['findings_count'],
                    security_approval='PENDING')
    run_stages(stages,execute,save)
    # Re-read every available validated workload directory. Preserve the
    # stop reason separately; do not turn report generation into acceptance.
    states={s['name']:s['status'] for s in stages}
    try:
        quality=consolidate(dataset=dataset if states['dataset'] in ('PASS_CONTENT','BLOCKED_RESOURCE') else None,
            native=native if states['native']=='PASS_CONTENT' else None,
            stability=stability if states['stability']=='PASS_CONTENT' else None)
        # Detect report replacement between stage validation and consolidation.
        for stage in stages:
            if stage['name'] not in ('dataset','native','stability'):continue
            if stage['status'] not in ('PASS_CONTENT','BLOCKED_RESOURCE'):continue
            gate=quality['gates'][stage['name']]
            exact(gate.get('wrapper_sha256'),stage['wrapper_sha256'],'stage evidence changed')
            require(gate['status'] in ('PASS_CONTENT','NOT_RUN'),'stage evidence invalid')
        publish(output/'quality.json',quality)
        report['quality_status']=quality['status']
        report['quality_sha256']=report_snapshot(output/'quality.json')[1]
        report['status']='CONTENT_FAILURE' if quality['status']=='CONTENT_FAILURE' or 'FAIL' in states.values() else (
            'INTERRUPTED' if 'INTERRUPTED' in states.values() else (
            'BLOCKED_RESOURCE' if 'BLOCKED_RESOURCE' in states.values() else 'REVIEW_REQUIRED'))
    except ERRORS as exc:
        report.update(status='CONTENT_FAILURE',quality_error=str(exc))
    finally:save(stages)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('candidate','host-path','output'):p.add_argument('--'+k,type=pathlib.Path,required=True)
    for k in ('retained-evidence','native-data-root','build-source'):p.add_argument('--'+k,type=pathlib.Path)
    p.add_argument('--build-sha')
    p.add_argument('--confirm-isolated-docker',action='store_true')
    p.add_argument('--confirm-isolated-local',action='store_true')
    p.add_argument('--allow-emulation',action='store_true')
    p.add_argument('--max-level',choices=tuple(PROFILES),default='L0')
    p.add_argument('--seconds',type=int,choices=DURATIONS,default=65)
    p.add_argument('--repeats',type=int,choices=(1,2,3),default=1)
    p.add_argument('--peak-tolerance-mib',type=int,default=0)
    p.add_argument('--timeout-seconds',type=int,default=3600)
    result=run(p.parse_args())
    print(json.dumps({'status':result['status'],'stages':result['stages'],
        'local_acceptance_authorized':False,'release_authorized':False},indent=2))
    return 0 if result['status']=='REVIEW_REQUIRED' else 2 if result['status']=='BLOCKED_RESOURCE' else 1

if __name__=='__main__':raise SystemExit(main())

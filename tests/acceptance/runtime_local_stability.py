"""Local mixed workload replay on the pinned experimental image, not release soak."""
import argparse,json,math,os,pathlib,subprocess,sys
from runtime_prune_full_scale import (SHA,PHYSICAL_IMAGE,EXPERIMENT_SHA,EXPERIMENT_RUN,
    collect_evidence,dataset_python,docker_resources,resource_delta,validate_resource_cleanup,
    report_snapshot,require_assertions,cmd,require,PHYSICAL_SCAN_SHA256)
from runtime_local_acceptance import GIB,MIB,exact,integer,preflight,validate_memory
from runtime_local_execution import daemon_identity,check_inventory,probe_volume,normalized_arch
from runtime_local_analysis import safe_read,same_value
from v2_release_gate import mixed_detail
from evidence import validate_mixed
from runtime_local_guard import guarded_run,validate_host_guard

DURATIONS=(65,300,1800)
VOLUME_FLOOR=5*GIB

def validate_raw(raw,seconds):
    require_assertions()
    require(type(seconds) is int and seconds in DURATIONS,'unsupported local duration')
    for k,v in dict(sha=SHA,image_id=PHYSICAL_IMAGE,image_revision=SHA,complete=True,
        storage_format='v2',evidence_schema=2,duration_requested_seconds=seconds,
        workers=4,memory_mib=256,verified_records=77,kill_exit_code=137).items():exact(raw[k],v,k)
    require(not any(k in raw for k in ('error','cleanup_error','cleanup_errors',
        'audit_run_id','audited_archive_sha256','audited_scan_sha256','raw_sha256')),
        'raw result contains errors or official audit bindings')
    elapsed=raw['elapsed_seconds']
    require(type(elapsed) in (int,float) and math.isfinite(elapsed) and seconds<=elapsed<=seconds+180,
            'invalid elapsed duration')
    integer(raw['operations'],'operations',1)
    validate_mixed(raw,seconds)
    mixed_detail(raw,seconds)
    for phase in ('telemetry_before','telemetry_after'):
        exact(raw[phase]['storage_format_version'],2,'V2 telemetry')
        for k in ('request_admission_rejections','response_timeouts','commit_errors','group_admission_rejections'):
            integer(raw[phase][k],k)
    before=raw['telemetry_before'];after=raw['telemetry_after']
    require(integer(after['group_writes'],'group writes')>integer(before['group_writes'],'group writes'),
            'no group write progress')
    require(1<=integer(after['active_request_peak'],'active request peak')<=4,'invalid active request peak')
    exact(after['storage_commit_uncertain'],0,'uncertain commit')
    points=raw['periodic_memory']
    # The frozen runner has a fixed 4 MiB overshoot tolerance. Do not
    # silently relabel this as zero-tolerance or production acceptance.
    running=[raw['initial_memory'],*points,raw['before_kill_memory']]
    for row in [*running,raw['after_restart_memory']]:
        validate_memory(row,256*MIB,4*MIB)
    disks=[raw['initial_disk'],*[p['disk'] for p in points],raw['before_kill_disk']]
    for row in [*disks,raw['after_restart_disk']]:
        for k in ('allocated_file_bytes','file_length_bytes','filesystem_available_bytes'):integer(row[k],k)
    require(raw['initial_disk']['filesystem_available_bytes']>=VOLUME_FLOOR,'local initial disk floor not met')
    return dict(duration_seconds=seconds,elapsed_seconds=elapsed,operations=raw['operations'],
        operations_per_second=raw['operations']/elapsed,verified_records=77,
        periodic_samples=len(points),running_peak_bytes=max(p['peak_bytes'] for p in running),
        restart_peak_bytes=raw['after_restart_memory']['peak_bytes'],
        peak_tolerance_bytes=4*MIB,
        initial_allocated_bytes=disks[0]['allocated_file_bytes'],
        max_observed_allocated_bytes=max(p['allocated_file_bytes'] for p in disks),
        before_kill_allocated_bytes=disks[-1]['allocated_file_bytes'],
        after_restart_allocated_bytes=raw['after_restart_disk']['allocated_file_bytes'],
        minimum_observed_free_bytes=min(p['filesystem_available_bytes'] for p in [*disks,raw['after_restart_disk']]),
        scope='drained SIGKILL recovery, not mid-commit or power-loss proof')

def review(root):
    require(root.is_dir() and not root.is_symlink(),'invalid stability root')
    w,h=safe_read(root,['local-stability.json'])
    for k,v in dict(schema=1,scope='LOCAL_STABILITY_ONLY',candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
        experiment_source_sha=EXPERIMENT_SHA,experiment_run_id=EXPERIMENT_RUN,
        derived_scan_sha256=PHYSICAL_SCAN_SHA256,release_authorized=False,complete=True,
        evidence_verification='PASS',resource_cleanup='PASS').items():exact(w[k],v,k)
    require(w['provenance_verification'] in ('LIVE_GITHUB_PASS','LIVE_GITHUB_PINNED_RETAINED_PASS'),
            'missing recorded provenance')
    require(not any(k in w for k in ('error','cleanup_error')),'runner error')
    validate_resource_cleanup(w['docker_resources_before'],w['docker_resources_after'],
        resource_delta(w['docker_resources_before'],w['docker_resources_after']))
    raw,digest=safe_read(root,['mixed.raw.json'])
    exact(w['raw_sha256'],digest,'raw digest')
    result=validate_raw(raw,w['duration_seconds'])
    same_value(w['metrics'],result,'reconstructed stability metrics')
    if 'host_guard_reserve_bytes' in w:
        exact(w['host_guard_reserve_bytes'],20*GIB,'stability host reserve')
        require('host_space_guard' in w,'missing host guard observation')
    guard=(validate_host_guard(w['host_space_guard'],20*GIB) if 'host_space_guard' in w
           else {'status':'NOT_RECORDED'})
    return dict(scope='LOCAL_STABILITY_CONTENT_ONLY',status='RAW_CONTENT_VALIDATED',
        wrapper_sha256=h,raw_sha256=digest,candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
        provenance='RECORDED_NOT_RECHECKED',hardware_attestation='NOT_VERIFIED',
        release_authorized=False,metrics=result,host_space_guard=guard,
        host_guard_reserve_bytes=w.get('host_guard_reserve_bytes'))

def run(a):
    require_assertions()
    require(a.confirm_isolated_docker,'explicit isolated Docker confirmation required')
    require(a.seconds in DURATIONS,'unsupported duration')
    candidate=a.candidate.resolve(strict=True)
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and
        not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),'frozen checkout not clean')
    sys.path[:0]=[str(candidate/'tests'),str(candidate/'tests/acceptance')]
    output=a.output.resolve()
    require(not output.is_relative_to(candidate),'output must be outside frozen checkout')
    retained=None
    if a.retained_evidence is not None:
        require(not a.retained_evidence.is_symlink(),'symlink evidence root')
        retained=a.retained_evidence.resolve(strict=True)
        require(not output.is_relative_to(retained) and not retained.is_relative_to(output),'separate evidence paths required')
    output.mkdir(mode=0o700)
    w=dict(schema=1,scope='LOCAL_STABILITY_ONLY',candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
        experiment_source_sha=EXPERIMENT_SHA,experiment_run_id=EXPERIMENT_RUN,duration_seconds=a.seconds,
        release_authorized=False,complete=False,resource_cleanup='NOT_RUN',evidence_verification='NOT_RUN',
        host_guard_reserve_bytes=20*GIB,
        image_retention='verified image retained for reuse')
    def save():
        tmp=output/'local-stability.tmp'
        tmp.write_text(json.dumps(w,indent=2,allow_nan=False)+'\n')
        tmp.replace(output/'local-stability.json')
    baseline=None;identity=None;save()
    try:
        identity=daemon_identity()
        initial=preflight(a.host_path,None,20*GIB,'L0')
        w['initial_preflight']=initial
        require(initial['docker']['NCPU']>=4 and initial['docker']['MemTotal']>=4*GIB,'insufficient Docker resources')
        require(initial['host_path_free_bytes']>=25*GIB,'insufficient host reserve plus stability space')
        baseline=docker_resources()
        require(not baseline['containers'],'isolated daemon must have no containers')
        w['docker_resources_before']=baseline
        evidence=output/'verified';evidence.mkdir(mode=0o700)
        producer,archive,tag=collect_evidence(evidence,EXPERIMENT_SHA,EXPERIMENT_RUN,w,retained=retained)
        require(daemon_identity()==identity,'Docker daemon changed')
        check_inventory(baseline)
        if not cmd(['docker','image','ls','--filter','reference='+tag,'--format','{{.ID}}']):
            cmd(['docker','load','-i',str(archive)],timeout=600)
        image=json.loads(cmd(['docker','image','inspect',tag]))[0]
        require(image['Id']==PHYSICAL_IMAGE and image['RootFS']['Layers']==producer['diff_ids'] and
            image['Config']['Labels']['org.opencontainers.image.revision']==SHA and
            image['Config']['User']=='10001' and image['Os']=='linux','loaded image mismatch')
        same_arch=normalized_arch(initial['docker']['Architecture'])==normalized_arch(image['Architecture'])
        require(same_arch or a.allow_emulation,'architecture mismatch; explicit emulation consent required')
        w['architecture_mismatch']=not same_arch
        w['volume_probe']=probe_volume(PHYSICAL_IMAGE,identity,baseline)
        require(w['volume_probe']['filesystem_available_bytes']>=VOLUME_FLOOR,'insufficient volume space')
        require(preflight(a.host_path,None,20*GIB,'L0')['host_path_free_bytes']>=25*GIB,'host space changed')
        require(daemon_identity()==identity,'Docker daemon changed')
        check_inventory(baseline)
        raw=output/'mixed.raw.json'
        env={k:v for k,v in os.environ.items() if not k.startswith(('RUSTCACHE_','PYTHON'))}
        env['GITHUB_SHA']=SHA
        save()
        with (output/'mixed.log').open('x') as log:
            w['host_space_guard']=guarded_run([*dataset_python(candidate/'tests/mixed_stress.py'),'--image',PHYSICAL_IMAGE,
                '--storage-format','v2','--seconds',str(a.seconds),'--require-image-revision','--output',str(raw)],
                cwd=candidate,env=env,stdout=log,timeout=a.seconds+600,
                host_path=a.host_path,reserve_bytes=20*GIB)
        data,digest=report_snapshot(raw)
        w.update(metrics=validate_raw(data,a.seconds),raw_sha256=digest)
        w['complete']=True
    except BaseException as exc:
        w.update(complete=False,error=str(exc));raise
    finally:
        try:
            if baseline is not None:
                require(daemon_identity()==identity,'daemon changed; inspect manually')
                w['docker_resources_after']=check_inventory(baseline)
                w['resource_cleanup']='PASS'
        except BaseException as exc:
            w.update(complete=False,resource_cleanup='FAIL',cleanup_error=str(exc));raise
        finally:save()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='mode',required=True)
    a=sub.add_parser('run')
    for k in ('candidate','host-path','output'):a.add_argument('--'+k,type=pathlib.Path,required=True)
    a.add_argument('--retained-evidence',type=pathlib.Path)
    a.add_argument('--confirm-isolated-docker',action='store_true')
    a.add_argument('--allow-emulation',action='store_true')
    a.add_argument('--seconds',type=int,choices=DURATIONS,default=65)
    b=sub.add_parser('review')
    b.add_argument('--result',type=pathlib.Path,required=True)
    b.add_argument('--output',type=pathlib.Path,required=True)
    args=p.parse_args()
    if args.mode=='run':run(args)
    else:
        result=review(args.result)
        with args.output.open('x') as f:json.dump(result,f,indent=2,allow_nan=False)

if __name__=='__main__':main()

"""Execute local progressive profiles on an explicitly isolated Docker daemon.

Uses live-verified pinned evidence, a fresh anonymous-volume probe, and the
unchanged frozen workload. Never authorizes a production release.
"""
import argparse,json,os,pathlib,subprocess,sys,uuid
from runtime_prune_full_scale import (SHA,PHYSICAL_IMAGE,EXPERIMENT_SHA,EXPERIMENT_RUN,
    collect_evidence,dataset_python,docker_resources,resource_delta,
    validate_resource_cleanup,report_snapshot,require_assertions,cmd,require)
from runtime_local_acceptance import GIB,MIB,PROFILES,profile,preflight,validate_raw,integer
from runtime_local_guard import guarded_run

def daemon_identity():
    require(not os.environ.get('DOCKER_HOST') and not os.environ.get('DOCKER_CONTEXT'),
            'Docker overrides unsupported')
    ctx=json.loads(cmd(['docker','context','inspect']))
    require(type(ctx) is list and len(ctx)==1,'ambiguous Docker context')
    endpoint=ctx[0]['Endpoints']['docker']['Host']
    require(endpoint.startswith('unix:///') and pathlib.Path(endpoint.removeprefix('unix://')).is_socket(),
            'local Unix socket required')
    info=json.loads(cmd(['docker','info','--format','{{json .}}']))
    require(info['OSType']=='linux' and str(info['CgroupVersion'])=='2','Linux cgroup v2 required')
    require(type(info['ID']) is str and bool(info['ID']),'daemon ID unavailable')
    return (ctx[0]['Name'],endpoint,info['ID'])

def normalized_arch(value):
    return {'x86_64':'amd64','aarch64':'arm64'}.get(value,value)

def disk_fields(raw):
    result={}
    for line in raw.splitlines():
        key,value=line.split('=',1)
        require(key not in result and value.isascii() and value.isdecimal(),'invalid disk probe field')
        result[key]=int(value)
    require(set(result)=={'file_length_bytes','allocated_file_bytes','filesystem_available_bytes'},
            'invalid disk probe schema')
    return result

def check_inventory(before):
    after=docker_resources()
    validate_resource_cleanup(before,after,resource_delta(before,after))
    return after

def inspect_container(cid):
    rows=json.loads(cmd(['docker','inspect',cid]))
    require(len(rows)==1 and rows[0]['Id']==cid,'container identity mismatch')
    return rows[0]

def volume_source(container):
    mounts=[m for m in container['Mounts'] if m['Destination']=='/data']
    require(len(mounts)==1 and mounts[0]['Type']=='volume' and mounts[0]['RW'],
            'expected writable disposable /data volume')
    return mounts[0]['Name']

def probe_volume(iid,identity,baseline):
    """Initialize only a fresh anonymous volume, then use fixed native statvfs."""
    ids=[]
    args=['--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
          '--memory','256m','--memory-swap','256m','--cpus','2','--pids-limit','128']
    def create(extra,operation):
        require(daemon_identity()==identity,'Docker daemon changed')
        cid=cmd(['docker','create','--name','rustcache-local-probe-'+uuid.uuid4().hex,
                 *args,*extra,iid,operation] if operation=='--init-v2' else
                ['docker','create','--name','rustcache-local-probe-'+uuid.uuid4().hex,
                 *args,*extra,iid,'--runtime-probe','disk'])
        require(len(cid)==64 and all(c in '0123456789abcdef' for c in cid),'invalid created ID')
        ids.append(cid)
        obj=inspect_container(cid)
        require(obj['Image']==iid,'probe image mismatch')
        return cid,obj
    try:
        require(daemon_identity()==identity,'Docker daemon changed')
        check_inventory(baseline)
        first,initial=create(['-e','RUSTCACHE_STORAGE_FORMAT=v2','-e','RUSTCACHE_PAGE_CACHE_MB=8'],'--init-v2')
        volume=volume_source(initial)
        require(volume not in baseline['volumes'],'probe volume already existed')
        cmd(['docker','start','-a',first],timeout=120)
        require(inspect_container(first)['State']['ExitCode']==0,'probe initialization failed')
        second,readback=create(['--volumes-from',first],'disk')
        require(volume_source(readback)==volume,'probe did not use initialized volume')
        raw=cmd(['docker','start','-a',second],timeout=120)
        require(inspect_container(second)['State']['ExitCode']==0,'disk probe failed')
        return disk_fields(raw)
    finally:
        # Only remove exact IDs returned by successful creates on this daemon.
        # An ambiguous timeout may leave resources: inventory then blocks.
        require(daemon_identity()==identity,'daemon changed; manual cleanup required')
        errors=[]
        for cid in reversed(ids):
            try:cmd(['docker','rm','-f','-v',cid],timeout=120)
            except Exception as exc:errors.append(str(exc))
        require(not errors,'probe cleanup failed: '+'; '.join(errors))
        check_inventory(baseline)

def schedule(levels,observe,execute,save):
    rows=[{'level':level,'status':'NOT_RUN'} for level in levels]
    save(rows)
    for row in rows:
        try:
            observation=observe(row['level'])
            row['preflight']=observation
            if observation['status']!='ELIGIBLE_PLAN_ONLY':
                row['status']='SKIPPED_RESOURCE';save(rows);break
            row['status']='RUNNING';save(rows)
            result=execute(row['level'])
            require(result['status']=='RAW_CONTENT_VALIDATED' and result['resource_cleanup']=='PASS',
                    'case validation or cleanup incomplete')
            row.update(status='PASS',result=result);save(rows)
        except BaseException as exc:
            row.update(status='FAIL',error=str(exc));save(rows);raise
    return rows

def run(a):
    require_assertions()
    require(a.confirm_isolated_docker,'explicit isolated Docker confirmation required')
    require(20<=a.reserve_gib<=1024,'invalid host reserve')
    require(0<=a.peak_tolerance_mib<=4,'invalid explicit tolerance')
    require(60<=a.timeout_seconds<=14400,'invalid per-profile timeout')
    candidate=a.candidate.resolve(strict=True)
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and
            not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),
            'frozen checkout not clean')
    sys.path[:0]=[str(candidate/'tests'),str(candidate/'tests/acceptance')]
    output=a.output.resolve()
    require(not output.is_relative_to(candidate),'output must be outside frozen checkout')
    retained=None
    if a.retained_evidence is not None:
        require(not a.retained_evidence.is_symlink(),'symlink evidence root')
        retained=a.retained_evidence.resolve(strict=True)
        require(not output.is_relative_to(retained) and not retained.is_relative_to(output),'separate evidence input/output required')
    output.mkdir(mode=0o700)
    report={'scope':'LOCAL_DEVELOPMENT_ONLY','release_authorized':False,
            'hardware_attestation':'NOT_VERIFIED','candidate_sha':SHA,
            'experiment_source_sha':EXPERIMENT_SHA,'experiment_run_id':EXPERIMENT_RUN,
            'status':'INCOMPLETE','profiles':[],'evidence_verification':'NOT_RUN',
            'resource_cleanup':'NOT_RUN','image_retention':'verified image retained for reuse',
            'peak_tolerance_mib':a.peak_tolerance_mib,'host_guard_reserve_bytes':a.reserve_gib*GIB}
    def save(rows=None):
        if rows is not None:report['profiles']=rows
        tmp=output/'local-acceptance.tmp'
        tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
        tmp.replace(output/'local-acceptance.json')
    save()
    baseline=None;identity=None
    try:
        identity=daemon_identity()
        report['initial_preflight']=preflight(a.host_path,None,a.reserve_gib*GIB,'L0')
        initial=report['initial_preflight']
        require(initial['docker']['NCPU']>=4 and initial['docker']['MemTotal']>=4*GIB,'insufficient Docker capacity')
        require(initial['host_path_free_bytes']>=a.reserve_gib*GIB+profile('L0')['required_free_bytes'],
                'insufficient host disk space for baseline')
        baseline=docker_resources()
        require(not baseline['containers'],'isolated Docker daemon must have no containers, including stopped')
        report['docker_resources_before']=baseline
        evidence=output/'verified';evidence.mkdir(mode=0o700)
        producer,archive,tag=collect_evidence(evidence,EXPERIMENT_SHA,EXPERIMENT_RUN,report,retained=retained)
        require(daemon_identity()==identity,'Docker daemon changed')
        check_inventory(baseline)
        existing=cmd(['docker','image','ls','--filter','reference='+tag,'--format','{{.ID}}'])
        if not existing:
            cmd(['docker','load','-i',str(archive)],timeout=600)
        image=json.loads(cmd(['docker','image','inspect',tag]))[0]
        require(image['Id']==PHYSICAL_IMAGE and image['RootFS']['Layers']==producer['diff_ids'] and
                image['Config']['Labels']['org.opencontainers.image.revision']==SHA and
                image['Config']['User']=='10001' and image['Os']=='linux','loaded image identity mismatch')
        daemon_arch=normalized_arch(initial['docker']['Architecture'])
        image_arch=normalized_arch(image['Architecture'])
        require(daemon_arch==image_arch or a.allow_emulation,'image/daemon architecture mismatch; explicit emulation consent required')
        report['platform']={'host':initial['host_arch'],'daemon':daemon_arch,'image':image_arch,
            'architecture_mismatch':daemon_arch!=image_arch,'native_performance_claim':False}
        save()
        levels=list(PROFILES)[:list(PROFILES).index(a.max_level)+1]
        def observe(level):
            require(daemon_identity()==identity,'Docker daemon changed')
            check_inventory(baseline)
            # Check host and daemon capacity before even allocating the probe.
            before=preflight(a.host_path,None,a.reserve_gib*GIB,level)['profiles'][-1]
            reasons=[r for r in before['reasons'] if r!='Docker volume free space not verified']
            if reasons:return dict(before,reasons=reasons)
            disk=probe_volume(PHYSICAL_IMAGE,identity,baseline)
            after=preflight(a.host_path,disk['filesystem_available_bytes'],a.reserve_gib*GIB,level)
            return dict(after['profiles'][-1],disk_probe=disk)
        def execute(level):
            require(daemon_identity()==identity,'Docker daemon changed')
            check_inventory(baseline)
            p=profile(level);folder=output/level;folder.mkdir(mode=0o700)
            raw=folder/'dataset.raw.json'
            env={k:v for k,v in os.environ.items() if not k.startswith(('RUSTCACHE_','PYTHON'))}
            env['GITHUB_SHA']=SHA
            try:
                with (folder/'dataset.log').open('x') as log:
                    guard=guarded_run([*dataset_python(candidate/'tests/dataset_stress.py'),
                        '--image',PHYSICAL_IMAGE,'--storage-format','v2','--require-image-revision',
                        '--dataset-mib',str(p['dataset_mib']),'--memory-mib',str(p['memory_mib']),
                        '--clients',str(p['clients']),'--payload-pattern','shake256',
                        '--page-cache-mib',str(p['page_cache_mib']),'--hot-cache-mib',str(p['hot_cache_mib']),
                        '--max-peak-overshoot-mib',str(a.peak_tolerance_mib),'--output',str(raw)],
                        cwd=candidate,env=env,stdout=log,timeout=a.timeout_seconds,
                        host_path=a.host_path,reserve_bytes=a.reserve_gib*GIB)
                data,digest=report_snapshot(raw)
                result=validate_raw(data,level,a.peak_tolerance_mib)
            finally:
                require(daemon_identity()==identity,'daemon changed; manual inspection required')
                after=check_inventory(baseline)
            result.update(raw_sha256=digest,resource_cleanup='PASS',docker_resources_after=after,host_space_guard=guard,
                peak_bytes=max(data[k]['peak_bytes'] for k in ('initial','before_restart','restart_initial','after_restart')),
                allocated_file_bytes=data['disk_after_restart']['allocated_file_bytes'],
                logical_bytes=data['logical_bytes'])
            result['peak_bytes']=max([result['peak_bytes']]+
                [r['memory']['peak_bytes'] for k in ('write_checkpoints','read_checkpoints') for r in data[k]])
            return result
        rows=schedule(levels,observe,execute,save)
        report['status']='PASS_REQUESTED_PROFILES' if all(r['status']=='PASS' for r in rows) else 'PARTIAL_OR_BLOCKED'
    except BaseException as exc:
        report.update(status='FAIL',error=str(exc));raise
    finally:
        try:
            if baseline is not None:
                require(daemon_identity()==identity,'daemon changed; manual inspection required')
                report['docker_resources_after']=check_inventory(baseline)
                report['resource_cleanup']='PASS'
        except BaseException as exc:
            report.update(status='FAIL',resource_cleanup='FAIL',cleanup_error=str(exc));raise
        finally:save()
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=pathlib.Path,required=True)
    p.add_argument('--host-path',type=pathlib.Path,required=True,help='actual Docker backing host filesystem')
    p.add_argument('--output',type=pathlib.Path,required=True)
    p.add_argument('--retained-evidence',type=pathlib.Path)
    p.add_argument('--confirm-isolated-docker',action='store_true')
    p.add_argument('--allow-emulation',action='store_true')
    p.add_argument('--max-level',choices=tuple(PROFILES),default='L0')
    p.add_argument('--reserve-gib',type=int,default=20)
    p.add_argument('--peak-tolerance-mib',type=int,default=0)
    p.add_argument('--timeout-seconds',type=int,default=3600)
    a=p.parse_args()
    result=run(a)
    if result['status']!='PASS_REQUESTED_PROFILES':sys.exit(2)

if __name__=='__main__':main()

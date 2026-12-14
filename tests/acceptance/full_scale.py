"""Run an isolated full-scale dataset gate from an exact trusted candidate SHA.

Requires a dedicated Linux Docker host, cgroup v2, and >=100 GiB + 256 MiB
free on the Docker volume filesystem. Never targets an existing cache.
Host inventory is observational; this is not an NVMe latency acceptance.
"""
import argparse, hashlib, json, math, os, pathlib, re, subprocess, sys, tempfile, uuid
from evidence import MIB, accounting, equal, latency, require

DATASET=20480
MEMORY=2048
CLIENTS=4
PAGE=64
HOT=128
FLOOR=(DATASET*5+256)*MIB
PLAN=64+8+PAGE+HOT+32*CLIENTS
def validate_report(x,sha,tolerance,storage_format='v1',*,dataset_mib=DATASET):
    require(dataset_mib in (10240,DATASET),'unsupported dataset profile')
    require(storage_format in ('v1','v2'),'invalid storage format')
    equal(x.get('storage_format','v1'),storage_format,'storage format')
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
    require(type(tolerance) is int and 0<=tolerance<=4*MIB and tolerance%MIB==0,'invalid peak tolerance')
    for k,v in {'sha':sha,'complete':True,'dataset_mib':dataset_mib,'memory_mib':MEMORY,
                'clients':CLIENTS,'page_cache_mib':PAGE,'hot_cache_mib':HOT,
                'planned_memory_mib':PLAN,'payload_pattern':'shake256',
                'acknowledged_records':dataset_mib,'verified_records':dataset_mib,
                'peak_overshoot_tolerance_bytes':tolerance,'required_free_bytes':((dataset_mib*5+256)*MIB)}.items():
        equal(x[k],v,k)
    require(not any(k in x for k in ('error','cleanup_error','cleanup_errors')),'dataset reports an error')
    if storage_format=='v2':
        equal(x['initialization']['exit_code'],0,'V2 initialization')
        accounting(x['restart_initial'],MEMORY*MIB,tolerance)
        points=x['read_checkpoints']
        equal([p['records'] for p in points],list(range(dataset_mib//CLIENTS,dataset_mib+1,dataset_mib//CLIENTS)),'V2 read checkpoint coverage')
        for point in points:accounting(point['memory'],MEMORY*MIB,tolerance)
    expected=dataset_mib*(MIB+8)+sum(len(f'data:{i}') for i in range(dataset_mib))
    equal(x['logical_bytes'],expected,'logical bytes')
    require(x['disk_initial']['filesystem_available_bytes']>=((dataset_mib*5+256)*MIB),'insufficient initial volume space')
    for phase in ('initial','before_restart','after_restart'):
        accounting(x[phase],MEMORY*MIB,tolerance)
    points=x['write_checkpoints']
    equal([p['records'] for p in points],list(range(256,dataset_mib+1,256)),'write checkpoint coverage')
    previous=0
    for point in points:
        at=point['elapsed_seconds']
        require(type(at) in (int,float) and math.isfinite(at) and previous<at<=x['write_seconds'],'invalid checkpoint time')
        accounting(point['memory'],MEMORY*MIB,tolerance)
        previous=at
    for phase in ('write','read'):
        latency(x[phase+'_latency'],dataset_mib)
    for name in ('write_seconds','verify_seconds'):
        require(type(x[name]) in (int,float) and math.isfinite(x[name]) and x[name]>0,'invalid duration')
    for name in ('disk_after_write','disk_after_restart'):
        disk=x[name]
        require(type(disk['allocated_file_bytes']) is int and disk['allocated_file_bytes']>0,'invalid allocation')
        require(type(disk['file_length_bytes']) is int and disk['file_length_bytes']>=expected,'invalid file length')
        require(type(disk['filesystem_available_bytes']) is int and disk['filesystem_available_bytes']>=0,'invalid free space')
    offline=x['offline_check'];equal(offline['exit_code'],0,'offline exit')
    fields=dict(t.split('=',1) for t in offline['stdout'].split() if '=' in t)
    equal(fields['integrity'],'ok','offline integrity')
    if storage_format=='v2':equal(fields['storage_format_version'],'2','offline format')
    equal(int(fields['entries']),dataset_mib,'offline records')
    equal(int(fields['ttl_entries']),0,'offline TTL')
    equal(int(fields['logical_bytes']),expected,'offline logical bytes')
    equal(int(fields['maintenance_page_cache_configured_bytes']),PAGE*MIB,'offline page cache')
    return {'candidate_sha':sha,'storage_format':storage_format,'records':dataset_mib,'logical_bytes':expected,'complete':True,
            'scope':'full-scale dataset and recovery; not NVMe latency or manual approval'}

def command(args,*,cwd=None,timeout=60):
    return subprocess.run(args,cwd=cwd,check=True,capture_output=True,text=True,timeout=timeout).stdout.strip()
def optional(args):
    try:return command(args)
    except (OSError,subprocess.SubprocessError):return None
def dataset_python():
    # The dataset workload uses assert for payload and resource checks.
    # Never inherit PYTHONOPTIMIZE or PYTHONPATH into its interpreter.
    return [sys.executable,'-E','-B']
def run(args):
    sha=args.sha
    storage_format=args.storage_format
    audit=args.audited_image
    physical=getattr(args,'dev_physical_image',None)
    dataset_mib=getattr(args,'dev_dataset_mib',DATASET)
    require(dataset_mib in (10240,DATASET),'unsupported dataset profile')
    require(dataset_mib==DATASET or (physical is not None and storage_format=='v2'),'10 GiB requires explicit Dev physical-image mode')
    floor=(dataset_mib*5+256)*MIB
    high=getattr(args,'dev_memory_high_mib',None)
    require(high is None or (high==1920 and physical is not None and dataset_mib==10240 and args.peak_tolerance_mib==0),'memory.high is explicit strict Dev 10 GiB only')
    require(not (audit is not None and physical is not None),'choose one image evidence mode')
    require((audit is None and physical is None) or storage_format=='v2','audited image requires V2')
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
    require(0<=args.peak_tolerance_mib<=4,'invalid explicit peak tolerance')
    repo=args.repo.resolve()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report={'candidate_sha':sha,'storage_format':storage_format,'dataset_mib':dataset_mib,'complete':False,'scope':'full-scale dataset and recovery; NVMe and manual approval separate'}
    def save():
        tmp=output/'full-scale-acceptance.tmp'
        tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
        tmp.replace(output/'full-scale-acceptance.json')
    save()
    tag='rustcache-acceptance:'+uuid.uuid4().hex
    built=False;worktree=False
    with tempfile.TemporaryDirectory(prefix='rustcache-candidate-') as root:
        checkout=pathlib.Path(root)/'source'
        try:
            actual=command(['git','rev-parse','--verify',sha+'^{commit}'],cwd=repo)
            equal(actual,sha,'resolved candidate SHA')
            info=json.loads(command(['docker','info','--format','{{json .}}']))
            equal(info['OSType'],'linux','Docker OS')
            equal(str(info['CgroupVersion']),'2','cgroup version')
            report['host_inventory']={'docker_name':info.get('Name'),'docker_os':info.get('OperatingSystem'),
                'kernel':info.get('KernelVersion'),'cpus':info.get('NCPU'),'memory_bytes':info.get('MemTotal'),
                'storage_driver':info.get('Driver'),'docker_root':info.get('DockerRootDir'),
                'local_block_inventory':optional(['lsblk','-J','-o','NAME,TYPE,SIZE,ROTA,TRAN,MOUNTPOINT']),
                'note':'Docker daemon may be remote; local block inventory does not prove backing NVMe'}
            save()
            command(['git','worktree','add','--detach',str(checkout),sha],cwd=repo,timeout=120)
            worktree=True
            equal(command(['git','rev-parse','HEAD'],cwd=checkout),sha,'worktree SHA')
            require(not command(['git','status','--porcelain'],cwd=checkout),'dirty candidate worktree')
            if physical is not None:
                # Explicit diagnostic route for the exact Dev derived image.
                # The original release gate continues to reject this variant.
                from dev_physical_full_scale import qualify,load_image,probe_volume
                summary,archive=qualify(physical,sha)
                image=load_image(summary,archive)
                available=probe_volume(image['Id'])
                report.update(evidence_scope='DEV_PHYSICAL_IMAGE_ONLY',release_authorized=False,
                    audited_archive_sha256=summary['image_archive_sha256'],audited_scan_sha256=summary['scan_sha256'],
                    preflight_volume_available_bytes=available,required_free_bytes=floor)
                save()
                require(available>=floor,'insufficient Docker volume space for requested dataset')
            elif audit is not None:
                # Import lazily: v2_release_gate imports validate_report.
                import image_audit as trivy
                from v2_release_gate import image_security
                summary=image_security(audit,sha)
                archive=trivy.verify_retained_archive(audit,summary)
                subprocess.run(['docker','load','-i',str(archive)],check=True,timeout=600)
                image=json.loads(command(['docker','image','inspect',summary['image_id']]))[0]
                equal(image['Id'],summary['image_id'],'audited image ID')
                equal(image['RootFS']['Layers'],summary['archive_identity']['diff_ids'],'audited image layers')
                report.update(audited_archive_sha256=summary['image_archive_sha256'],audited_scan_sha256=summary['scan_sha256'])
            else:
                # Legacy standalone build; V2 production gate additionally
                # requires exact audited image identity.
                with (output/'build.log').open('w') as log:
                    subprocess.run(['docker','build','-f',('deploy/Dockerfile.v2' if storage_format=='v2' else 'deploy/Dockerfile'),'--label',
                        'org.opencontainers.image.revision='+sha,'-t',tag,'.'],cwd=checkout,
                        stdout=log,stderr=subprocess.STDOUT,check=True,timeout=1800)
                built=True
                image=json.loads(command(['docker','image','inspect',tag]))[0]
            equal(image['Config']['Labels']['org.opencontainers.image.revision'],sha,'image revision label')
            report['image_id']=image['Id'];save()
            raw=output/'dataset-stress-results.json'
            env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
            env['GITHUB_SHA']=sha
            entry='tests/dataset_stress.py'
            if high is not None:
                entry=str(pathlib.Path(__file__).resolve().with_name('dev_dataset_memory_high.py'))
                report.update(dev_memory_high_bytes=high*MIB,dev_harness_sha256=hashlib.sha256(pathlib.Path(entry).read_bytes()).hexdigest())
                save()
            with (output/'dataset.log').open('w') as log:
                # Old V1 candidate runners need not support newer flags.
                flags=['--storage-format','v2','--require-image-revision'] if storage_format=='v2' else []
                subprocess.run([*dataset_python(),entry,'--image',image['Id'],*flags,
                    '--dataset-mib',str(dataset_mib),'--memory-mib',str(MEMORY),'--clients',str(CLIENTS),
                    '--payload-pattern','shake256','--page-cache-mib',str(PAGE),'--hot-cache-mib',str(HOT),
                    '--max-peak-overshoot-mib',str(args.peak_tolerance_mib),'--output',str(raw)],
                    cwd=checkout,env=env,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=14400)
            data=raw.read_bytes()
            dataset=json.loads(data)
            if storage_format=='v2':
                equal(dataset['image_id'],image['Id'],'dataset image ID')
                equal(dataset['image_revision'],sha,'dataset image revision')
            if high is not None:
                for sample in [dataset[k] for k in ('initial','before_restart','restart_initial','after_restart')]+[p['memory'] for p in dataset['write_checkpoints']+dataset['read_checkpoints']]:
                    equal(sample['dev_memory_high_bytes'],high*MIB,'memory.high sample')
                equal(dataset['initial']['dev_memory_high_bytes'],high*MIB,'initial memory.high')
            report['dataset_evidence']=validate_report(dataset,sha,args.peak_tolerance_mib*MIB,storage_format,dataset_mib=dataset_mib)
            report['dataset_sha256']=hashlib.sha256(data).hexdigest()
            report['complete']=True
        except Exception as exc:
            report['error']=str(exc);raise
        finally:
            cleanup=[]
            if built:
                try:command(['docker','image','rm',tag],timeout=120)
                except Exception as exc:cleanup.append(str(exc))
            if worktree:
                try:command(['git','worktree','remove','--force',str(checkout)],cwd=repo,timeout=120)
                except Exception as exc:cleanup.append(str(exc))
            if cleanup:
                report['cleanup_errors']=cleanup;report['complete']=False
            save()
    return 0 if report['complete'] else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=pathlib.Path,default=pathlib.Path('.'))
    p.add_argument('--sha',required=True)
    p.add_argument('--storage-format',choices=('v1','v2'),default='v1')
    p.add_argument('--audited-image',type=pathlib.Path,help='V2 security artifact directory containing retained archive')
    p.add_argument('--dev-physical-image',type=pathlib.Path,help='exact reviewed TTL derived artifact; diagnostic only, not release approval')
    p.add_argument('--output',required=True,type=pathlib.Path,help='new evidence directory, must not exist')
    p.add_argument('--dev-dataset-mib',type=int,choices=(10240,DATASET),default=DATASET,help='explicit Dev dataset profile; 10 GiB is not the 20 GiB release gate')
    p.add_argument('--dev-memory-high-mib',type=int,choices=(1920,),help='explicit Dev early reclaim, does not increase memory.max')
    p.add_argument('--peak-tolerance-mib',type=int,default=0,help='explicit 0–4 MiB transient tolerance')
    raise SystemExit(run(p.parse_args()))

"""Run an isolated full-scale dataset gate from an exact trusted candidate SHA.

Requires a dedicated Linux Docker host, cgroup v2, and >=100 GiB + 256 MiB
free on the Docker volume filesystem. Never targets an existing cache.
Host inventory is observational; this is not an NVMe latency acceptance.
"""
import argparse, hashlib, json, math, os, pathlib, re, subprocess, tempfile, uuid
from evidence import MIB, accounting, equal, latency, require

DATASET=20480
MEMORY=2048
CLIENTS=4
PAGE=64
HOT=128
FLOOR=(DATASET*5+256)*MIB
PLAN=64+8+PAGE+HOT+32*CLIENTS
def validate_report(x,sha,tolerance):
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
    require(type(tolerance) is int and 0<=tolerance<=4*MIB and tolerance%MIB==0,'invalid peak tolerance')
    for k,v in {'sha':sha,'complete':True,'dataset_mib':DATASET,'memory_mib':MEMORY,
                'clients':CLIENTS,'page_cache_mib':PAGE,'hot_cache_mib':HOT,
                'planned_memory_mib':PLAN,'payload_pattern':'shake256',
                'acknowledged_records':DATASET,'verified_records':DATASET,
                'peak_overshoot_tolerance_bytes':tolerance,'required_free_bytes':FLOOR}.items():
        equal(x[k],v,k)
    require('error' not in x,'dataset reports an error')
    expected=DATASET*(MIB+8)+sum(len(f'data:{i}') for i in range(DATASET))
    equal(x['logical_bytes'],expected,'logical bytes')
    require(x['disk_initial']['filesystem_available_bytes']>=FLOOR,'insufficient initial volume space')
    for phase in ('initial','before_restart','after_restart'):
        accounting(x[phase],MEMORY*MIB,tolerance)
    points=x['write_checkpoints']
    equal([p['records'] for p in points],list(range(256,DATASET+1,256)),'write checkpoint coverage')
    previous=0
    for point in points:
        at=point['elapsed_seconds']
        require(type(at) in (int,float) and math.isfinite(at) and previous<at<=x['write_seconds'],'invalid checkpoint time')
        accounting(point['memory'],MEMORY*MIB,tolerance)
        previous=at
    for phase in ('write','read'):
        latency(x[phase+'_latency'],DATASET)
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
    equal(int(fields['entries']),DATASET,'offline records')
    equal(int(fields['ttl_entries']),0,'offline TTL')
    equal(int(fields['logical_bytes']),expected,'offline logical bytes')
    equal(int(fields['maintenance_page_cache_configured_bytes']),PAGE*MIB,'offline page cache')
    return {'candidate_sha':sha,'records':DATASET,'logical_bytes':expected,'complete':True,
            'scope':'full-scale dataset and recovery; not NVMe latency or manual approval'}

def command(args,*,cwd=None,timeout=60):
    return subprocess.run(args,cwd=cwd,check=True,capture_output=True,text=True,timeout=timeout).stdout.strip()
def optional(args):
    try:return command(args)
    except (OSError,subprocess.SubprocessError):return None
def run(args):
    sha=args.sha
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
    require(0<=args.peak_tolerance_mib<=4,'invalid explicit peak tolerance')
    repo=args.repo.resolve()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report={'candidate_sha':sha,'complete':False,'scope':'full-scale dataset and recovery; NVMe and manual approval separate'}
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
            # Build exact checkout; unique tag prevents accidental reuse of
            # a local image with a mutable shared tag. Use ID for all test runs.
            with (output/'build.log').open('w') as log:
                subprocess.run(['docker','build','-f','deploy/Dockerfile','--label',
                    'org.opencontainers.image.revision='+sha,'-t',tag,'.'],cwd=checkout,
                    stdout=log,stderr=subprocess.STDOUT,check=True,timeout=1800)
            built=True
            image=json.loads(command(['docker','image','inspect',tag]))[0]
            equal(image['Config']['Labels']['org.opencontainers.image.revision'],sha,'image revision label')
            report['image_id']=image['Id'];save()
            raw=output/'dataset-stress-results.json'
            env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
            env['GITHUB_SHA']=sha
            with (output/'dataset.log').open('w') as log:
                subprocess.run(['python3','tests/dataset_stress.py','--image',image['Id'],
                    '--dataset-mib',str(DATASET),'--memory-mib',str(MEMORY),'--clients',str(CLIENTS),
                    '--payload-pattern','shake256','--page-cache-mib',str(PAGE),'--hot-cache-mib',str(HOT),
                    '--max-peak-overshoot-mib',str(args.peak_tolerance_mib),'--output',str(raw)],
                    cwd=checkout,env=env,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=14400)
            data=raw.read_bytes()
            report['dataset_evidence']=validate_report(json.loads(data),sha,args.peak_tolerance_mib*MIB)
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
    p.add_argument('--output',required=True,type=pathlib.Path,help='new evidence directory, must not exist')
    p.add_argument('--peak-tolerance-mib',type=int,default=0,help='explicit 0–4 MiB transient tolerance')
    raise SystemExit(run(p.parse_args()))

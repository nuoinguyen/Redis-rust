"""Bounded Linux-local native comparison, separate from official NVMe gates.

Reuse the frozen matrix workload and row validator. No Docker image identity,
hard memory cap, native NVMe assertion, or approved performance thresholds.
"""
import argparse,json,math,os,pathlib,re,shutil,statistics,sys
from runtime_prune_full_scale import SHA,cmd,require,require_assertions,report_snapshot
from runtime_native_acceptance import native_process_group
from runtime_local_acceptance import GIB,MIB,exact,integer
from nvme_matrix import executable_digest
from v2_release_gate import compare

ENGINES=('redis-aof-always','rustcache-v2-disk','rustcache-v2-hybrid')
PROFILES=(('hot80',.95),('uniform',.50))
PIPELINES=(1,16)
CLIENTS,KEYS,SIZE,OPS=2,256,4096,1024
FLOOR=20*GIB+5*KEYS*SIZE+256*MIB
BUILD_MARGIN=4*GIB

# Only the reviewed frozen source is imported by the child.
WORKER=r"""
import json,pathlib,sys
candidate,folder,log,binary,redis,engine,dist,ratio,pipeline,expected,output=sys.argv[1:]
root=pathlib.Path(candidate)
sys.path[:0]=[str(root/'tests'/'acceptance'),str(root/'tests')]
from nvme_matrix import run_case
from v2_release_gate import row_check
row=run_case(pathlib.Path(folder),pathlib.Path(log),pathlib.Path(binary),pathlib.Path(redis),
             engine,dist,float(ratio),int(pipeline),2,256,4096,1024,
             expected_binary_sha256=expected)
row_check(row,2,256,4096,1024)
with pathlib.Path(output).open('x') as f:json.dump(row,f,allow_nan=False)
"""

def case_plan(repeat):
    integer(repeat,'repeat')
    # Rotate order to reduce systematic first-engine bias.
    order=ENGINES[repeat%len(ENGINES):]+ENGINES[:repeat%len(ENGINES)]
    return [(e,d,r,p) for d,r in PROFILES for p in PIPELINES for e in order]

def verify_case(row,case,binary_digest,redis_digest):
    from v2_release_gate import row_check
    e,d,r,p=case
    for k,v in dict(engine=e,distribution=d,read_ratio=r,pipeline=p).items():exact(row[k],v,k)
    expected=redis_digest if e==ENGINES[0] else binary_digest
    for k in ('started_executable_sha256','restarted_executable_sha256'):exact(row[k],expected,k)
    row_check(row,CLIENTS,KEYS,SIZE,OPS)

def summarize(repeats):
    require(type(repeats) is list and bool(repeats),'no repeats')
    indexed=[]
    for rows in repeats:
        compare(rows,CLIENTS,KEYS,SIZE,OPS,ENGINES,PIPELINES,PROFILES)
        indexed.append({(r['engine'],r['distribution'],r['read_ratio'],r['pipeline']):r for r in rows})
    result=[]
    for e,d,r,p in case_plan(0):
        rows=[x[(e,d,r,p)] for x in indexed]
        item=dict(engine=e,distribution=d,read_ratio=r,pipeline=p,repeats=len(rows))
        for key,values in {
            'ops_per_sec':[x['ops_per_sec'] for x in rows],
            'p99_ms':[x['latency']['p99_ms'] for x in rows],
            'hwm_bytes':[x['process_after']['hwm_bytes'] for x in rows],
            'allocated_to_payload_ratio':[x['allocated_to_payload_ratio'] for x in rows]
        }.items():
            require(all(type(v) in (int,float) and math.isfinite(v) and v>=0 for v in values),'invalid metric')
            item[key]=dict(median=statistics.median(values),min=min(values),max=max(values))
        result.append(item)
    # Comparisons use the same profile and actual Redis baseline only.
    by={(r['engine'],r['distribution'],r['pipeline']):r for r in result}
    for item in result:
        ref=by[(ENGINES[0],item['distribution'],item['pipeline'])]
        item['relative_to_redis']={}
        for k in ('ops_per_sec','p99_ms','hwm_bytes','allocated_to_payload_ratio'):
            baseline=ref[k]['median']
            item['relative_to_redis'][k]=item[k]['median']/baseline if baseline else None
    return result

def run(a):
    require_assertions()
    require(sys.platform=='linux','Linux /proc required; not supported on macOS host or Windows')
    require(a.confirm_isolated_local,'explicit local isolation confirmation required')
    require(1<=a.repeats<=3,'repeats must be 1-3')
    require(60<=a.case_timeout<=900,'invalid case timeout')
    candidate=a.candidate.resolve(strict=True)
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and
        not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),'frozen checkout not clean')
    build_source=candidate if a.build_source is None else a.build_source.resolve(strict=True)
    build_sha=SHA if a.build_sha is None else a.build_sha
    require((a.build_source is None)==(a.build_sha is None),'build source and SHA must be supplied together')
    require(re.fullmatch('[0-9a-f]{40}',build_sha) is not None,'full build SHA required')
    def check_checkout(path,sha):
        require(cmd(['git','rev-parse','HEAD'],cwd=path)==sha and
                not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=path),
                'candidate or workload checkout changed')
    check_checkout(build_source,build_sha)
    require(not a.data_root.is_symlink(),'symlink data root')
    root=a.data_root.resolve(strict=True);output=a.output.resolve()
    require(root.is_dir() and not any(root.iterdir()),'dedicated empty data root required')
    for x,y in ((root,candidate),(output,candidate),(output,root),(root,build_source),(output,build_source)):
        require(not x.is_relative_to(y) and not y.is_relative_to(x),'workspace paths must be disjoint')
    cpu=len(os.sched_getaffinity(0))
    mem=int(next(line.split()[1] for line in pathlib.Path('/proc/meminfo').read_text().splitlines()
                 if line.startswith('MemAvailable:')))*1024
    require(cpu>=4 and mem>=4*GIB,'requires at least 4 available CPUs and 4 GiB available memory')
    require(shutil.disk_usage(root).free>=FLOOR+BUILD_MARGIN,'insufficient space for local data and build')
    redis=pathlib.Path(shutil.which('redis-server') or '/nonexistent').resolve()
    cargo=shutil.which('cargo')
    require(redis.is_file() and cargo is not None,'existing redis-server and cargo required')
    output.mkdir(mode=0o700)
    report=dict(schema=2,scope='LOCAL_NATIVE_COMPARISON_ONLY',candidate_sha=build_sha,
        workload_sha=SHA,release_authorized=False,requested_repeats=a.repeats,
        complete=False,resource_cleanup='NOT_RUN',performance_policy='NOT_EVALUATED',
        native_nvme='NOT_RUN',memory_cap='NOT_ENFORCED',image_identity='NOT_APPLICABLE_NATIVE_BUILD',
        repeats=[],clients=CLIENTS,keys=KEYS,value_bytes=SIZE,operations_per_case=OPS,
        host=dict(cpus=cpu,available_memory_bytes=mem,kernel=os.uname().release,
            architecture=os.uname().machine,data_device=root.stat().st_dev,
            cpu_affinity=sorted(os.sched_getaffinity(0))),
        durability='Redis AOF fsync always vs RustCache durable transactions, group commit disabled; not identical failure models')
    def save():
        tmp=output/'local-native-comparison.tmp'
        tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
        tmp.replace(output/'local-native-comparison.json')
    save()
    env={k:v for k,v in os.environ.items() if not k.startswith(('RUSTCACHE_','PYTHON','CARGO_TARGET_DIR','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS'))}
    env['CARGO_NET_OFFLINE']='true'
    # Build source is explicitly operator-trusted; local Cargo config/build scripts may execute.
    # The workload remains the frozen source; candidate test code is never imported.
    target=root/'build';target.mkdir(mode=0o700)
    try:
        report['rustc_version']=cmd(['rustc','-vV'],cwd=build_source)
        report['cargo_version']=cmd([cargo,'--version'],cwd=build_source)
        report['lock_sha256']=executable_digest(build_source/'Cargo.lock')
        report['redis_version']=cmd([str(redis),'--version'])
        report['redis_sha256']=executable_digest(redis)
        with (output/'build.log').open('x') as log:
            native_process_group([cargo,'build','--locked','--offline','--release','-p','rustcache-server',
                '--features','experimental-v2','--target-dir',str(target)],
                cwd=build_source,env=env,log=log,timeout=1800)
        check_checkout(build_source,build_sha)
        binary=target/'release'/'rustcache'
        report['binary_sha256']=executable_digest(binary);save()
        for repeat in range(a.repeats):
            rows=[];report['repeats'].append(rows);save()
            for index,case in enumerate(case_plan(repeat)):
                require(root.stat().st_dev==report['host']['data_device'],'data filesystem changed')
                require(shutil.disk_usage(root).free>=FLOOR,'insufficient remaining data space')
                check_checkout(candidate,SHA)
                check_checkout(build_source,build_sha)
                label=f'r{repeat+1}-c{index+1}'
                folder=root/label;folder.mkdir(mode=0o700)
                raw=output/(label+'.json')
                e,d,r,p=case
                expected=report['redis_sha256'] if e==ENGINES[0] else report['binary_sha256']
                with (output/(label+'.worker.log')).open('x') as log:
                    native_process_group([sys.executable,'-E','-B','-c',WORKER,str(candidate),str(folder),
                        str(output/(label+'.server.log')),str(binary),str(redis),e,d,str(r),str(p),expected,str(raw)],
                        cwd=candidate,env=env,log=log,timeout=a.case_timeout)
                row,digest=report_snapshot(raw)
                verify_case(row,case,report['binary_sha256'],report['redis_sha256'])
                # Only remove our private case directory after supervised child success.
                shutil.rmtree(folder)
                rows.append(dict(row,raw_sha256=digest));save()
        report['summary']=summarize(report['repeats'])
        shutil.rmtree(target)
        require(not any(root.iterdir()),'local data root not cleaned')
        report.update(complete=True,resource_cleanup='PASS')
    except BaseException as exc:
        # Preserve any owned leftovers after an interrupted/failed group for
        # manual inspection; never recursively delete ambiguous live data.
        report.update(complete=False,resource_cleanup='NOT_VERIFIED',error=str(exc))
        raise
    finally:save()
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=pathlib.Path,required=True)
    p.add_argument('--build-source',type=pathlib.Path,help='explicitly trusted clean candidate checkout; defaults to frozen')
    p.add_argument('--build-sha',help='exact full SHA of trusted build source')
    p.add_argument('--data-root',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    p.add_argument('--confirm-isolated-local',action='store_true')
    p.add_argument('--repeats',type=int,default=1)
    p.add_argument('--case-timeout',type=int,default=300)
    run(p.parse_args())

if __name__=='__main__':main()

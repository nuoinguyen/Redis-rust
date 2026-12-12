"""Isolated native-process comparison on an OS-reported direct PCIe NVMe filesystem.
Not a proof of physical device identity, cgroup limits, or power-loss equivalence.
No external endpoints; benchmark files only in new temporary directories.
"""
import argparse, concurrent.futures, contextlib, hashlib, json, math, os, pathlib, random, re, shutil, socket, subprocess, sys, tempfile, threading, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import Client
from evidence import equal, require, latency, MIB
from full_scale import command

ENGINES=('redis-aof-always','rustcache-disk','rustcache-hybrid')
PROFILES=(('hot80',.95),('uniform',.50))
PIPELINES=(1,16)
V2_ENGINES=ENGINES+('rustcache-v2-disk','rustcache-v2-hybrid')
CHUNK_KIB=(60,120,240)
PAGE_MIB=(16,64)
def tuning_cases():
    return [(chunk,page) for chunk in CHUNK_KIB for page in PAGE_MIB]

def storage_identity(root):
    mount=json.loads(command(['findmnt','-J','-T',str(root),'-o','MAJ:MIN,FSTYPE,SOURCE,TARGET']))['filesystems']
    require(len(mount)==1,'ambiguous filesystem mapping')
    fs=mount[0]
    require(fs['fstype'] in ('ext4','xfs'),'requires direct ext4/xfs filesystem; stacked filesystems unsupported')
    major=fs['maj:min']
    require(re.fullmatch(r'[0-9]+:[0-9]+',major) is not None,'invalid device mapping')
    device=(pathlib.Path('/sys/dev/block')/major).resolve(strict=True)
    disk=device.parent if (device/'partition').exists() else device
    match=re.fullmatch(r'(nvme[0-9]+)n[0-9]+',disk.name)
    require(match is not None,'filesystem is not on a direct NVMe namespace')
    require(not any((disk/'slaves').iterdir()),'stacked block devices unsupported')
    transport=(pathlib.Path('/sys/class/nvme')/match.group(1)/'transport').read_text().strip()
    equal(transport,'pcie','NVMe controller transport')
    # Cross-check kernel device number with the actual directory's st_dev.
    equal(f'{os.major(root.stat().st_dev)}:{os.minor(root.stat().st_dev)}',major,'filesystem device')
    return {'mount':fs,'namespace':disk.name,'sysfs':str(disk),'transport':transport,
            'scope':'OS-reported direct PCIe NVMe; virtualized hardware is not excluded'}
def validate_profile(clients,keys,size,ops,experimental=False):
    require(1<=clients<=32 and 32*clients<=keys<=262144 and keys%clients==0,'invalid worker/key partition')
    require(128<=size<=(MIB if experimental else 65536) and 1<=ops<=1000000 and ops%clients==0 and ops>=clients*16,'invalid payload/operation count')
    require(keys*size<=5*1024*MIB,'comparison dataset cap is 5 GiB')
def payload(worker,key,revision,size):
    return hashlib.shake_256(f'{worker}:{key}:{revision}'.encode()).digest(size)
def key(w,k):return f'bench:{w}:{k}'
def summary(samples):
    if not samples:return None
    a=sorted(samples)
    return {'count':len(a),**{f'p{p}_ms':a[math.ceil(len(a)*p/100)-1] for p in (50,95,99)},'max_ms':a[-1]}
def connect(port):
    c=Client(port);c.s.settimeout(60)
    if c.cmd('AUTH','test-only')!=b'OK':
        c.close();raise RuntimeError('authentication failed')
    return c
def info(port):
    with connect(port) as c:return dict(line.split(':',1) for line in c.cmd('INFO').decode().splitlines() if ':' in line)
def executable_digest(path):
    # Stream the executable instead of allocating its entire contents.
    with path.open('rb') as src:
        return hashlib.file_digest(src,'sha256').hexdigest()

def running_executable(pid,expected):
    actual=executable_digest(pathlib.Path('/proc')/str(pid)/'exe')
    equal(actual,expected,'running executable digest')
    return actual

def proc_stats(pid):
    root=pathlib.Path('/proc')/str(pid)
    status=dict(line.split(':',1) for line in (root/'status').read_text().splitlines() if ':' in line)
    io={k:int(v) for k,v in (line.split(':',1) for line in (root/'io').read_text().splitlines())}
    fields=(root/'stat').read_text().rsplit(')',1)[1].split()
    return {'rss_bytes':int(status['VmRSS'].split()[0])*1024,'hwm_bytes':int(status['VmHWM'].split()[0])*1024,
            'read_bytes':io['read_bytes'],'write_bytes':io['write_bytes'],'cpu_ticks':int(fields[11])+int(fields[12])}
def owns_loopback_listener(pid,port):
    """Check Linux TCP LISTEN inode against the launched process's FDs.

    A free-port probe is not a reservation. Never use PING/AUTH to probe
    an unrelated listener that wins the bind race.
    """
    root=pathlib.Path('/proc')/str(pid)
    address=f'0100007F:{port:04X}'
    listeners=set()
    try:
        for line in (root/'net/tcp').read_text().splitlines()[1:]:
            fields=line.split()
            if fields[1].upper()==address and fields[3]=='0A':
                listeners.add('socket:['+fields[9]+']')
        if not listeners:return False
        owned=set()
        for fd in (root/'fd').iterdir():
            try:owned.add(os.readlink(fd))
            except FileNotFoundError:continue # FD closed concurrently.
        # Fail closed on ambiguous ownership, including SO_REUSEPORT.
        return len(listeners)==1 and listeners.issubset(owned)
    except (FileNotFoundError,ProcessLookupError):
        return False

@contextlib.contextmanager
def server(engine,folder,binary,redis,clients,quota,log,extra=None):
    folder=folder.resolve(strict=True)
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    if engine==ENGINES[0]:
        argv=[str(redis),'--bind','127.0.0.1','--port',str(port),
              '--save','','--appendonly','yes','--appendfsync','always','--auto-aof-rewrite-percentage','0',
              '--dir',str(folder),'--requirepass','test-only']
    else:
        slots=clients+2
        v2=engine.startswith('rustcache-v2-')
        env.update(RUSTCACHE_STORAGE_FORMAT='v2' if v2 else 'v1',RUSTCACHE_ADDR=f'127.0.0.1:{port}',RUSTCACHE_DB=str(folder/'cache.redb'),
            RUSTCACHE_PASSWORD='test-only',RUSTCACHE_MODE=engine.removeprefix('rustcache-v2-' if v2 else 'rustcache-'),
            RUSTCACHE_PAGE_CACHE_MB='64',RUSTCACHE_HOT_CACHE_MB='128',
            RUSTCACHE_MAX_CONNECTIONS=str(slots),RUSTCACHE_CONNECTION_BUDGET_MB=str(32*slots),
            RUSTCACHE_MAX_WORK=str(slots),RUSTCACHE_LOGICAL_QUOTA_MB=str(quota),
            RUSTCACHE_GROUP_COMMIT_US='0',RUSTCACHE_DISK_EVICTION='noeviction',
            RUSTCACHE_CLEANUP_MS='60000')
        for k,v in (extra or {}).items():
            require(k not in ('RUSTCACHE_DB','RUSTCACHE_ADDR','RUSTCACHE_STORAGE_FORMAT','RUSTCACHE_PASSWORD','RUSTCACHE_MODE'),'unsafe test override')
            env[k]=str(v)
        argv=[str(binary)]
        if v2 and not (folder/'cache.redb').exists():
            with log.open('ab') as sink:
                subprocess.run(argv+['--init-v2'],env=env,cwd=folder,stdout=sink,stderr=subprocess.STDOUT,check=True,timeout=60)
    with log.open('ab') as sink:
        p=subprocess.Popen(argv,env=env,cwd=folder,stdout=sink,stderr=subprocess.STDOUT)
        try:
            for _ in range(600):
                if p.poll() is not None:raise RuntimeError(f'server exited {p.returncode}')
                if owns_loopback_listener(p.pid,port):
                    try:
                        with connect(port) as c:
                            if c.cmd('PING')==b'PONG':
                                require(p.poll() is None and owns_loopback_listener(p.pid,port),'server listener identity changed')
                                break
                    except (OSError,AssertionError,RuntimeError):pass
                time.sleep(.1)
            else:raise RuntimeError('server startup timeout or listener not owned by launched process')
            if engine==ENGINES[0]:
                with connect(port) as c:
                    for k,v in [('appendonly',b'yes'),('appendfsync',b'always'),('auto-aof-rewrite-percentage',b'0'),('maxmemory',b'0'),('maxmemory-policy',b'noeviction')]:
                        equal(c.cmd('CONFIG','GET',k),[k.encode(),v],f'Redis {k}')
            require(p.poll() is None and owns_loopback_listener(p.pid,port),'listener identity before workload')
            yield p,port
            require(p.poll() is None and owns_loopback_listener(p.pid,port),'listener identity after workload')
        except BaseException:
            # Preserve the originating exception and a bounded log tail.
            sink.flush()
            with log.open('rb') as source:
                source.seek(max(0,log.stat().st_size-8192))
                print(f'{engine} diagnostic:\n'+source.read().decode(errors='replace'),file=sys.stderr)
            raise
        finally:
            if p.poll() is None:p.terminate()
            try:p.wait(timeout=60)
            except subprocess.TimeoutExpired:p.kill();p.wait();raise
            if sys.exc_info()[0] is None:require(p.returncode==0,f'{engine} server exit {p.returncode}')

def run_case(folder,log,binary,redis,engine,distribution,ratio,pipeline,clients,keys,size,ops,extra=None,expected_binary_sha256=None):
    executable=redis if engine==ENGINES[0] else binary
    expected=expected_binary_sha256 if expected_binary_sha256 is not None else executable_digest(executable)
    equal(executable_digest(executable),expected,'candidate executable before case')
    per=keys//clients;hot=max(1,per//32);quota=math.ceil(keys*(size+64)/MIB)+64
    revisions=[[0]*per for _ in range(clients)]
    def verify(port):
        with connect(port) as c:
            for w in range(clients):
                for k,rev in enumerate(revisions[w]):
                    require(c.cmd('GET',key(w,k))==payload(w,k,rev,size),f'wrong final value {w}:{k}')
        return keys
    with server(engine,folder,binary,redis,clients,quota,log,extra=extra) as (p,port):
        started_digest=running_executable(p.pid,expected)
        with connect(port) as c:
            for w in range(clients):
                for k in range(per):
                    equal(c.cmd('SET',key(w,k),payload(w,k,0,size)),b'OK','preload ACK')
            # Same warmup on all engines. Hot-set membership is not a
            # cache-hit or physical disk-I/O assertion.
            for _ in range(2):
                for w in range(clients):
                    for k in range(hot):
                        equal(c.cmd('GET',key(w,k)),payload(w,k,0,size),'warmup')
        before=info(port);resource_before=proc_stats(p.pid)
        layout={}
        if engine!=ENGINES[0]:
            expected_page=int((extra or {}).get('RUSTCACHE_PAGE_CACHE_MB',64))*MIB
            equal(int(before['page_cache_configured_bytes']),expected_page,'page cache')
            layout['page_cache_bytes']=expected_page
            if engine.startswith('rustcache-v2-'):
                expected_chunk=int((extra or {}).get('RUSTCACHE_V2_CHUNK_KB',60))*1024
                equal(int(before['storage_format_version']),2,'V2 format')
                equal(int(before['storage_chunk_bytes']),expected_chunk,'persisted chunk size')
                layout['storage_chunk_bytes']=expected_chunk
            else:
                equal(int(before.get('storage_format_version',1)),1,'V1 format')
        barrier=threading.Barrier(clients,timeout=60)
        def worker(w):
            rng=random.Random(973+w)
            samples={k:[] for k in ('read','write','hot_read','other_read')}
            with connect(port) as c:
                barrier.wait()
                for off in range(0,ops//clients,pipeline):
                    frames=[];expected=[]
                    for _ in range(min(pipeline,ops//clients-off)):
                        k=(rng.randrange(hot) if rng.random()<.8 else rng.randrange(hot,per)) if distribution=='hot80' else rng.randrange(per)
                        if rng.random()<ratio:
                            frames.append(Client.frame('GET',key(w,k)))
                            expected.append(('read',k,payload(w,k,revisions[w][k],size)))
                        else:
                            revisions[w][k]+=1
                            frames.append(Client.frame('SET',key(w,k),payload(w,k,revisions[w][k],size)))
                            expected.append(('write',k,b'OK'))
                    start=time.perf_counter_ns()
                    c.s.sendall(b''.join(frames))
                    for typ,k,want in expected:
                        got=c.read();ms=(time.perf_counter_ns()-start)/1e6
                        require(got==want,f'wrong {typ} reply {w}:{k}')
                        samples[typ].append(ms)
                        if typ=='read':samples['hot_read' if k<hot else 'other_read'].append(ms)
            return samples
        begin=time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
            results=list(pool.map(worker,range(clients)))
        elapsed=time.perf_counter()-begin
        after=info(port);resource_after=proc_stats(p.pid)
        classes={k:[v for r in results for v in r[k]] for k in results[0]}
        all_samples=classes['read']+classes['write']
        equal(len(all_samples),ops,'operations')
        telemetry={}
        if engine!=ENGINES[0]:
            for k in ('l1_hits','l1_misses','commit_attempts','commit_errors','request_admission_rejections','response_timeouts'):
                telemetry[k]=int(after[k])-int(before[k])
            for k in ('commit_errors','request_admission_rejections','response_timeouts'):equal(telemetry[k],0,k)
            equal(telemetry['l1_hits']+telemetry['l1_misses'],len(classes['read']),'read accounting')
            equal(int(after['storage_commit_uncertain']),0,'storage certainty')
        else:
            equal(after['aof_last_write_status'],'ok','Redis AOF write status')
        verified=verify(port)
        running_executable(p.pid,expected)
    # Restart the same server and verify exact durable final state.
    equal(executable_digest(executable),expected,'candidate executable before restart')
    with server(engine,folder,binary,redis,clients,quota,log,extra=extra) as (restarted,port):
        restarted_digest=running_executable(restarted.pid,expected)
        if engine.startswith('rustcache-v2-'):
            equal(int(info(port)['storage_chunk_bytes']),layout['storage_chunk_bytes'],'reopened chunk size')
        recovered=verify(port)
        running_executable(restarted.pid,expected)
    stat_rows=[p.stat() for p in folder.rglob('*') if p.is_file()]
    allocated=sum(st.st_blocks*512 for st in stat_rows)
    apparent=sum(st.st_size for st in stat_rows)
    logical_payload=keys*size
    write_payload=len(classes['write'])*size
    read_payload=len(classes['read'])*size
    write_io=resource_after['write_bytes']-resource_before['write_bytes']
    read_io=resource_after['read_bytes']-resource_before['read_bytes']
    row={'engine':engine,'distribution':distribution,'read_ratio':ratio,'pipeline':pipeline,
        'operations':ops,'clients':clients,'keys':keys,'value_bytes':size,'seconds':elapsed,'ops_per_sec':ops/elapsed,'latency':summary(all_samples),
        'latency_by_type':{k:summary(v) for k,v in classes.items()},
        'verified_records':verified,'recovered_records':recovered,'errors':0,
        'started_executable_sha256':started_digest,'restarted_executable_sha256':restarted_digest,
        'process_before':resource_before,'process_after':resource_after,
        'process_delta':{k:resource_after[k]-resource_before[k] for k in ('read_bytes','write_bytes','cpu_ticks')},
        'allocated_file_bytes':allocated,'apparent_file_bytes':apparent,'telemetry_delta':telemetry,
        'layout':layout,'logical_payload_bytes':logical_payload,'write_payload_bytes':write_payload,'read_payload_bytes':read_payload,
        'allocated_to_payload_ratio':allocated/logical_payload,
        'process_write_io_to_payload_ratio':write_io/write_payload if write_payload else None,
        'process_read_io_to_payload_ratio':read_io/read_payload if read_payload else None}
    latency(row['latency'],ops)
    return row

def run(args):
    experimental=args.experimental_v2
    validate_profile(args.clients,args.keys,args.value_bytes,args.operations,experimental)
    engines=V2_ENGINES if experimental else ENGINES
    pipelines=(1,) if args.value_bytes>65536 else PIPELINES
    require(re.fullmatch('[0-9a-f]{40}',args.sha) is not None,'full candidate SHA required')
    repo=args.repo.resolve();root=args.data_root.resolve(strict=True);output=args.output.resolve()
    require(root.is_dir(),'data root must be a directory')
    output.mkdir(parents=True,exist_ok=False)
    report={'candidate_sha':args.sha,'complete':False,'scope':'native-process direct-NVMe comparison; no hard memory cap or power-loss equivalence',
            'clients':args.clients,'keys':args.keys,'value_bytes':args.value_bytes,'operations_per_case':args.operations,'cases':[],
            'experimental_v2':experimental,'tuning_cases':[],
            'io_semantics':'Linux process I/O bytes divided by acknowledged payload bytes; not device or NAND write amplification',
            'latency_semantics':'batch send to observed reply; client validation, queueing and scheduling included; hot key is not proven L1 hit'}
    def save():
        name='v2-nvme-matrix' if experimental else 'nvme-matrix'
        tmp=output/(name+'.tmp');tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n');tmp.replace(output/(name+'.json'))
    save()
    with tempfile.TemporaryDirectory(prefix='rustcache-nvme-build-') as tmp:
        checkout=pathlib.Path(tmp)/'source';created=False
        try:
            identity=storage_identity(root);report['storage']=identity
            mem=int(next(line.split()[1] for line in pathlib.Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemTotal:')))*1024
            cpu=len(os.sched_getaffinity(0))
            require(cpu>=8 and mem>=30*1024*MIB,'dedicated host requires >=8 available CPUs and approximately 32 GiB RAM')
            require(shutil.disk_usage(root).free>=5*args.keys*args.value_bytes+256*MIB,'insufficient benchmark volume space')
            redis=pathlib.Path(shutil.which('redis-server') or '/nonexistent').absolute()
            require(redis.is_file(),'redis-server missing')
            report['host']={'cpus_available':cpu,'memory_bytes':mem,'kernel':os.uname().release,
                            'redis_version':command([str(redis),'--version']),'redis_sha256':executable_digest(redis),
                            'rustc':command(['rustc','--version']),'clock_ticks_per_second':os.sysconf('SC_CLK_TCK')}
            equal(command(['git','rev-parse','--verify',args.sha+'^{commit}'],cwd=repo),args.sha,'candidate SHA')
            command(['git','worktree','add','--detach',str(checkout),args.sha],cwd=repo,timeout=120);created=True
            equal(command(['git','rev-parse','HEAD'],cwd=checkout),args.sha,'checkout SHA')
            require(not command(['git','status','--porcelain'],cwd=checkout),'dirty candidate checkout')
            with (output/'build.log').open('w') as log:
                build=['cargo','build','--locked','--release','-p','rustcache-server','--target-dir',str(pathlib.Path(tmp)/'target')]
                if experimental:build+=['--features','experimental-v2']
                subprocess.run(build,
                               cwd=checkout,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=1800)
            binary=pathlib.Path(tmp)/'target/release/rustcache'
            report['binary_sha256']=executable_digest(binary);save()
            for engine in engines:
                for dist,ratio in PROFILES:
                    for pipeline in pipelines:
                        equal(storage_identity(root),identity,'storage identity changed')
                        require(shutil.disk_usage(root).free>=5*args.keys*args.value_bytes+256*MIB,'insufficient remaining disk space')
                        label=f'{engine}-{dist}-p{pipeline}'
                        with tempfile.TemporaryDirectory(prefix=label+'-',dir=root) as folder:
                            equal(storage_identity(pathlib.Path(folder)),identity,'case filesystem')
                            row=run_case(pathlib.Path(folder),output/(label+'.log'),binary,redis,engine,dist,ratio,pipeline,
                                         args.clients,args.keys,args.value_bytes,args.operations,
                                         expected_binary_sha256=report['host']['redis_sha256'] if engine==ENGINES[0] else report['binary_sha256'])
                        report['cases'].append(row);save()
            require(len(report['cases'])==len(engines)*len(PROFILES)*len(pipelines),'incomplete matrix')
            if experimental:
                # Same exact workload, independent fresh files, persisted
                # chunk layout and verified runtime page cache on every run.
                for chunk,page in tuning_cases():
                    equal(storage_identity(root),identity,'storage identity changed')
                    require(shutil.disk_usage(root).free>=5*args.keys*args.value_bytes+256*MIB,'insufficient tuning disk space')
                    label=f'v2-hybrid-chunk{chunk}-page{page}'
                    with tempfile.TemporaryDirectory(prefix=label+'-',dir=root) as folder:
                        equal(storage_identity(pathlib.Path(folder)),identity,'tuning filesystem')
                        row=run_case(pathlib.Path(folder),output/(label+'.log'),binary,redis,'rustcache-v2-hybrid','uniform',.50,1,
                                     args.clients,args.keys,args.value_bytes,args.operations,
                                     extra={'RUSTCACHE_V2_CHUNK_KB':chunk,'RUSTCACHE_PAGE_CACHE_MB':page},
                                     expected_binary_sha256=report['binary_sha256'])
                    report['tuning_cases'].append(row);save()
                require(len(report['tuning_cases'])==len(tuning_cases()),'incomplete tuning matrix')
            report['complete']=True
        except Exception as exc:
            report['error']=str(exc);raise
        finally:
            if created:
                try:command(['git','worktree','remove','--force',str(checkout)],cwd=repo,timeout=120)
                except Exception as exc:report['cleanup_error']=str(exc);report['complete']=False
            save()
    return 0 if report['complete'] else 1

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=pathlib.Path,default=pathlib.Path('.'))
    p.add_argument('--sha',required=True)
    p.add_argument('--experimental-v2',action='store_true',help='separate V2 evidence, not the existing V1 release gate')
    p.add_argument('--data-root',type=pathlib.Path,required=True,help='dedicated direct NVMe filesystem directory')
    p.add_argument('--output',type=pathlib.Path,required=True,help='new evidence directory')
    p.add_argument('--clients',type=int,default=8)
    p.add_argument('--keys',type=int,default=16384)
    p.add_argument('--value-bytes',type=int,default=65536)
    p.add_argument('--operations',type=int,default=32768)
    raise SystemExit(run(p.parse_args()))

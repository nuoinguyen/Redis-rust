"""Isolated cgroup-v2 dataset > memory acceptance test; Docker required.

Uses a disposable container and anonymous volume, verifies every acknowledged
record after restart. No production endpoints or host bind mounts.
"""
import argparse, concurrent.futures, hashlib, json, os, pathlib, subprocess, time, uuid
from support import Client
from integration.container_runtime import docker, inspect, wait_ready
MIB=1024*1024
ROOT=pathlib.Path(__file__).resolve().parents[2]

def payload(i,pattern='repeat'):
    # SHAKE generates reproducible, high-entropy bytes without retaining the
    # dataset in client memory. This is not cryptographic key generation.
    seed=i.to_bytes(8,'big')
    if pattern=='shake256':return hashlib.shake_256(seed).digest(MIB)
    if pattern=='repeat':return hashlib.sha256(seed).digest()*(MIB//32)
    raise ValueError('unknown payload pattern')

def latency_summary(samples):
    ordered=sorted(samples)
    if not ordered:raise ValueError('empty latency sample')
    def q(percent):
        return ordered[(len(ordered)*percent+99)//100-1]
    return {'count':len(ordered),'p50_ms':q(50),'p95_ms':q(95),'p99_ms':q(99),'max_ms':ordered[-1]}

def native_fields(cid,operation):
    raw=docker('exec',cid,'rustcache','--runtime-probe',operation)
    result={}
    for line in raw.splitlines():
        key,value=line.split('=',1)
        if key in result or not value.isascii() or not value.isdecimal():
            raise ValueError('invalid native telemetry field')
        result[key]=int(value)
    return result

def memory_events(raw):
    # Match the native V2 probe's counter contract. Never silently replace
    # a conflicting value in a duplicate row or accept signed counters.
    result={}
    for line in raw.splitlines():
        parts=line.split()
        if len(parts)!=2:
            raise ValueError('invalid memory event row')
        key,value=parts
        if (not key or not all(c in 'abcdefghijklmnopqrstuvwxyz0123456789_' for c in key)
                or key in result or not value.isascii() or not value.isdecimal()):
            raise ValueError('invalid or duplicate memory event')
        count=int(value)
        if count>2**64-1:
            raise ValueError('memory event counter overflow')
        result[key]=count
    if not {'oom','oom_kill'}<=result.keys():
        raise ValueError('missing required OOM counters')
    return result

def accounting(cid,native=False):
    if native:
        fields=native_fields(cid,'memory')
        events={k.removeprefix('event.'):fields.pop(k) for k in list(fields) if k.startswith('event.')}
        if set(fields)!=set(('peak_bytes','current_bytes','limit_bytes','swap_limit_bytes')) or not {'oom','oom_kill'}<=events.keys():
            raise ValueError('incomplete native memory telemetry')
        return dict(fields,events=events)
    def read(name):return docker('exec',cid,'cat','/sys/fs/cgroup/'+name)
    # Sample current before the cumulative peak, as in the native probe.
    # Separate cgroup reads are not an atomic snapshot.
    return {'current_bytes':int(read('memory.current')),
            'peak_bytes':int(read('memory.peak')),
            'limit_bytes':int(read('memory.max')),
            'swap_limit_bytes':int(read('memory.swap.max')),
            'events':memory_events(read('memory.events'))}

def disk_accounting(cid,native=False):
    if native:
        fields=native_fields(cid,'disk')
        if set(fields)!=set(('file_length_bytes','allocated_file_bytes','filesystem_available_bytes')):
            raise ValueError('incomplete native disk telemetry')
        return fields
    # st_size is apparent file length; st_blocks counts allocated blocks.
    # Neither measures cumulative device writes or flash write amplification.
    size,blocks,block_bytes=map(int,docker('exec',cid,'stat','-c','%s %b %B','/data/rustcache.redb').split())
    available_kib=int(docker('exec',cid,'df','-Pk','/data').splitlines()[-1].split()[3])
    return {'file_length_bytes':size,'allocated_file_bytes':blocks*block_bytes,
            'filesystem_available_bytes':available_kib*1024}

def check_accounting(data,limit,overshoot):
    # Linux memory.max may be temporarily exceeded during reclaim:
    # https://docs.kernel.org/admin-guide/cgroup-v2.html
    # This explicit test-policy tolerance is NOT a kernel guarantee.
    assert data['limit_bytes']==limit and data['swap_limit_bytes']==0,data
    if not 0<data['current_bytes']<=data['peak_bytes']<=limit+overshoot:
        raise ValueError('inconsistent or out-of-policy memory current/peak sample')
    events=data['events']
    # Missing required counters are not evidence of zero OOM events.
    if type(events) is not dict or not {'oom','oom_kill'}<=events.keys():
        raise ValueError('missing required OOM counters')
    for event in ('oom','oom_kill','oom_group_kill'):
        if event in events and (type(events[event]) is not int or events[event]!=0):
            raise ValueError('invalid or nonzero memory event: '+event)

def run(args):
    dataset=args.dataset_mib;memory=args.memory_mib
    if not 128<=memory<=4096 or not memory<dataset<=32768:
        raise ValueError('requires 128–4096 MiB memory and a larger dataset, max 32768 MiB')
    if not 1<=args.clients<=8:raise ValueError('clients must be 1–8')
    if not 0<=args.max_peak_overshoot_mib<=4:raise ValueError('peak tolerance must be 0–4 MiB')
    tolerance=args.max_peak_overshoot_mib*MIB
    # Match the real application planning formula (BB18), not just cgroup cap.
    connections=max(8,args.clients+2)
    if not 1<=args.page_cache_mib<=512 or not 0<=args.hot_cache_mib<=1024:
        raise ValueError('invalid dataset cache budgets')
    planned=64+connections+args.page_cache_mib+args.hot_cache_mib+32*args.clients
    if planned>memory:raise ValueError(f'need at least {planned} MiB for {args.clients} active reader slots; reduce clients or increase memory')
    fmt=args.storage_format
    image=json.loads(docker('image','inspect',args.image))[0]
    image_id=image['Id']
    revision=(image['Config'].get('Labels') or {}).get('org.opencontainers.image.revision')
    if args.require_image_revision:
        assert revision==os.environ['GITHUB_SHA'],'image candidate mismatch'
    cid=docker('create','--memory',f'{memory}m','--memory-swap',f'{memory}m','--cpus','2',
        '--pids-limit','128','--cap-drop','ALL','--security-opt','no-new-privileges',
        '-p','127.0.0.1::6380','-e','RUSTCACHE_PASSWORD=test-only',
        '-e',f'RUSTCACHE_STORAGE_FORMAT={fmt}','-e','RUSTCACHE_MODE=hybrid','-e',f'RUSTCACHE_PAGE_CACHE_MB={args.page_cache_mib}',
        '-e',f'RUSTCACHE_HOT_CACHE_MB={args.hot_cache_mib}',
        '-e',f'RUSTCACHE_MAX_CONNECTIONS={connections}','-e',f'RUSTCACHE_CONNECTION_BUDGET_MB={32*connections}',
        '-e',f'RUSTCACHE_ACTIVE_REQUEST_BUDGET_MB={32*args.clients}','-e',f'RUSTCACHE_MEMORY_BUDGET_MB={memory}',
        '-e',f'RUSTCACHE_MAX_WORK={connections}','-e',f'RUSTCACHE_LOGICAL_QUOTA_MB={dataset+64}',
        '-e','RUSTCACHE_DISK_EVICTION=noeviction','-e','RUSTCACHE_GROUP_COMMIT_US=0',
        '-e','RUSTCACHE_CLEANUP_MS=60000',image_id)
    report={'scope':'dataset exceeds configured cgroup memory; not NVMe performance acceptance',
            'sha':os.getenv('GITHUB_SHA','local'),'storage_format':fmt,'image_id':image_id,'image_revision':revision,'dataset_mib':dataset,'memory_mib':memory,
            'clients':args.clients,'planned_memory_mib':planned,'complete':False,'peak_overshoot_tolerance_bytes':tolerance,
            'payload_pattern':args.payload_pattern,'page_cache_mib':args.page_cache_mib,'hot_cache_mib':args.hot_cache_mib,
            'acknowledged_records':0,'verified_records':0,'write_checkpoints':[],'read_checkpoints':[]}
    def save():
        tmp=args.output.with_name(args.output.name+'.tmp')
        tmp.write_text(json.dumps(report,indent=2)+'\n');tmp.replace(args.output)
    def connect(port):
        c=Client(port);c.s.settimeout(30)
        if c.cmd('AUTH','test-only')!=b'OK':c.close();raise RuntimeError('authentication failed')
        return c
    def io_snapshot():
        # Optional accounting; devices may represent virtual/layered storage.
        # Never interpret these counters as NAND write amplification.
        try:
            raw=(docker('exec',cid,'rustcache','--runtime-probe','io') if fmt=='v2' else docker('exec',cid,'cat','/sys/fs/cgroup/io.stat'))
            return {parts[0]:{k:int(v) for k,v in (field.split('=',1) for field in parts[1:])}
                    for parts in (line.split() for line in raw.splitlines()) if parts}
        except (subprocess.CalledProcessError,ValueError,OSError):
            return None
    def read_info(c):
        return dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
    def verify_budget(c):
        info=read_info(c)
        if fmt=='v2':
            assert int(info[b'storage_format_version'])==2,info
            assert int(info[b'storage_chunk_bytes'])==61440,info
        else:
            assert int(info.get(b'storage_format_version',b'1'))==1,info
        assert int(info[b'planned_memory_mb'])==planned,info
        assert int(info[b'memory_budget_mb'])==memory,info
        assert int(info[b'request_slot_limit'])==args.clients,info
        assert int(info[b'page_cache_configured_bytes'])==args.page_cache_mib*MIB,info
        assert int(info[b'l1_capacity_bytes'])==args.hot_cache_mib*MIB,info
        return info
    def offline_verify():
        # Exclusive stopped-volume check. Same image and memory/swap cap;
        # no network or host bind mount. redb open can perform recovery.
        name='rustcache-check-'+uuid.uuid4().hex
        try:
            result=subprocess.run(['docker','run','--rm','--name',name,'--network','none',
                '--memory',f'{memory}m','--memory-swap',f'{memory}m','--cpus','2',
                '--pids-limit','128','--cap-drop','ALL','--security-opt','no-new-privileges',
                '--volumes-from',cid,'-e',f'RUSTCACHE_STORAGE_FORMAT={fmt}','-e',f'RUSTCACHE_PAGE_CACHE_MB={args.page_cache_mib}',
                image_id,'--check'],capture_output=True,text=True,timeout=600)
            report['offline_check']={'exit_code':result.returncode,'stdout':result.stdout.strip(),
                                     'stderr':result.stderr.strip()}
            save()
            result.check_returncode()
            fields=dict(token.split('=',1) for token in result.stdout.split() if '=' in token)
            assert fields['integrity']=='ok',fields
            if fmt=='v2':assert fields['storage_format_version']=='2',fields
            assert int(fields['entries'])==dataset and int(fields['ttl_entries'])==0,fields
            assert int(fields['logical_bytes'])==report['logical_bytes'],fields
            assert int(fields['maintenance_page_cache_configured_bytes'])==args.page_cache_mib*MIB,fields
        finally:
            subprocess.run(['docker','rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90)
    def stop():
        docker('stop','--time','30',cid)
        state=inspect(cid)['State']
        assert state['ExitCode']==0 and not state['OOMKilled'],state
    try:
        save()
        if fmt=='v2':
            # Initialize only the fresh anonymous volume, never an existing cache.
            name='rustcache-init-'+uuid.uuid4().hex
            try:
                init=subprocess.run(['docker','run','--rm','--name',name,'--network','none',
                    '--memory',f'{memory}m','--memory-swap',f'{memory}m','--cpus','2',
                    '--pids-limit','128','--cap-drop','ALL','--security-opt','no-new-privileges',
                    '--volumes-from',cid,'-e','RUSTCACHE_STORAGE_FORMAT=v2',
                    '-e',f'RUSTCACHE_PAGE_CACHE_MB={args.page_cache_mib}',image_id,'--init-v2'],
                    capture_output=True,text=True,timeout=120)
                report['initialization']={'exit_code':init.returncode,'stdout':init.stdout.strip(),'stderr':init.stderr.strip()};save()
                init.check_returncode()
            finally:
                subprocess.run(['docker','rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90)
        docker('start',cid)
        assert inspect(cid)['Image']==image_id,'unexpected running image'
        port=wait_ready(cid)
        host=inspect(cid)['HostConfig']
        assert host['Memory']==memory*MIB and host['MemorySwap']==memory*MIB
        # Refuse unsafe low disk headroom; no writes outside disposable volume.
        report['disk_initial']=disk_accounting(cid,native=fmt=='v2')
        # BB15 observed apparent file length ~4x payload. A conservative 5x
        # provisioning floor is a test policy, not a redb allocation guarantee.
        required=(dataset*5+256)*MIB
        report['required_free_bytes']=required;save()
        if report['disk_initial']['filesystem_available_bytes']<required:
            raise RuntimeError('insufficient isolated volume free space for database and recovery')
        report['initial']=accounting(cid,native=fmt=='v2');save()
        check_accounting(report['initial'],memory*MIB,tolerance)
        report['io_before_write']=io_snapshot();save()
        start=time.monotonic()
        write_lat=[]
        with connect(port) as c:
            before=verify_budget(c)
            for i in range(dataset):
                data=payload(i,args.payload_pattern)
                began=time.perf_counter_ns()
                reply=c.cmd('SET',f'data:{i}',data)
                write_lat.append((time.perf_counter_ns()-began)/1e6)
                assert reply==b'OK',(i,reply)
                report['acknowledged_records']=i+1
                if (i+1)%256==0:
                    sample=accounting(cid,native=fmt=='v2')
                    report['write_checkpoints'].append({'records':i+1,'elapsed_seconds':time.monotonic()-start,'memory':sample})
                    save();check_accounting(sample,memory*MIB,tolerance)
            info=verify_budget(c)
            for metric in (b'commit_errors',b'request_admission_rejections',b'response_timeouts'):
                assert info[metric]==before[metric],(metric,before[metric],info[metric])
            assert int(info[b'active_request_peak'])<=args.clients
            expected_bytes=dataset*(MIB+8)+sum(len(f'data:{i}') for i in range(dataset))
            assert int(info[b'logical_bytes'])==expected_bytes,info
            report['logical_bytes']=int(info[b'logical_bytes'])
            report['physical_file_bytes']=int(info[b'physical_file_bytes'])
        report['write_seconds']=time.monotonic()-start
        report['write_latency']=latency_summary(write_lat)
        del write_lat
        report['io_after_write']=io_snapshot()
        report['disk_after_write']=disk_accounting(cid,native=fmt=='v2')
        report['disk_after_write']['file_length_to_logical_ratio']=report['disk_after_write']['file_length_bytes']/report['logical_bytes']
        report['disk_after_write']['allocated_to_logical_ratio']=report['disk_after_write']['allocated_file_bytes']/report['logical_bytes']
        report['acknowledged_records']=dataset
        report['before_restart']=accounting(cid,native=fmt=='v2');save()
        check_accounting(report['before_restart'],memory*MIB,tolerance)
        stop()
        docker('start',cid);port=wait_ready(cid)
        assert inspect(cid)['Image']==image_id,'unexpected restarted image'
        with connect(port) as c:verify_before=verify_budget(c)
        report['restart_initial']=accounting(cid,native=fmt=='v2');save()
        check_accounting(report['restart_initial'],memory*MIB,tolerance)
        report['io_before_verify']=io_snapshot();save()
        start=time.monotonic()
        def verify(worker):
            lat=[]
            with connect(port) as c:
                for i in range(worker,dataset,args.clients):
                    expected=payload(i,args.payload_pattern)
                    began=time.perf_counter_ns()
                    actual=c.cmd('GET',f'data:{i}')
                    lat.append((time.perf_counter_ns()-began)/1e6)
                    assert actual==expected,f'wrong or missing key {i}'
            return lat
        read_lat=[]
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.clients) as pool:
            for lat in pool.map(verify,range(args.clients)):
                report['verified_records']+=len(lat);read_lat.extend(lat)
                sample=accounting(cid,native=fmt=='v2')
                report['read_checkpoints'].append({'records':report['verified_records'],'memory':sample})
                save();check_accounting(sample,memory*MIB,tolerance)
        report['read_latency']=latency_summary(read_lat)
        del read_lat
        with connect(port) as c:
            verify_after=verify_budget(c)
            assert int(verify_after[b'logical_bytes'])==report['logical_bytes']
            for metric in (b'commit_errors',b'request_admission_rejections',b'response_timeouts',b'storage_commit_uncertain'):
                assert verify_after[metric]==verify_before[metric]==b'0',(metric,verify_before[metric],verify_after[metric])
        assert report['verified_records']==dataset
        report['verify_seconds']=time.monotonic()-start
        report['io_after_verify']=io_snapshot()
        report['disk_after_restart']=disk_accounting(cid,native=fmt=='v2')
        report['after_restart']=accounting(cid,native=fmt=='v2');save()
        check_accounting(report['after_restart'],memory*MIB,tolerance)
        stop()
        offline_verify()
        report['complete']=True
    except Exception as e:
        report['complete']=False;report['error']=str(e);raise
    finally:
        try:
            subprocess.run(['docker','rm','-f','-v',cid],check=True,timeout=90)
        except Exception as e:
            report['complete']=False;report['cleanup_error']=str(e);raise
        finally:save()
    print(json.dumps(report,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image',default='rustcache:ci')
    p.add_argument('--require-image-revision',action='store_true')
    p.add_argument('--storage-format',choices=('v1','v2'),default='v1')
    p.add_argument('--dataset-mib',type=int,default=320)
    p.add_argument('--memory-mib',type=int,default=256)
    p.add_argument('--clients',type=int,default=4)
    p.add_argument('--payload-pattern',choices=('repeat','shake256'),default='repeat')
    p.add_argument('--page-cache-mib',type=int,default=8)
    p.add_argument('--hot-cache-mib',type=int,default=16)
    p.add_argument('--max-peak-overshoot-mib',type=int,default=0,
                   help='explicit transient peak tolerance (0–4 MiB); default strict')
    p.add_argument('--output',type=pathlib.Path,default=ROOT/'dataset-stress-results.json')
    run(p.parse_args())

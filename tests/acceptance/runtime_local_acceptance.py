"""Local-only profile planner and raw content validator; never starts a workload.

The Docker volume free-space observation is supplied by the operator, not
inferred from host disk usage. Plans are advisory and cannot authorize runs.
"""
import argparse,json,math,os,pathlib,shutil,sys,unittest
from runtime_prune_full_scale import (SHA,PHYSICAL_IMAGE,MIB,require_assertions,
    require,report_snapshot,cmd)
from evidence import accounting,latency

GIB=1024*MIB
PROFILES={'L0':(320,256,8,16),'L1':(1024,256,8,16),
          'L2':(2560,256,8,16),'L3':(5120,512,64,128),
          'L4':(10240,1024,64,128)}
CLIENTS=4

def integer(value,name,minimum=0):
    require(type(value) is int and value>=minimum,'invalid '+name)
    return value

def exact(value,expected,name):
    require(type(value) is type(expected) and value==expected,'mismatch: '+name)

def profile(level):
    d,m,p,h=PROFILES[level]
    planned=64+max(8,CLIENTS+2)+p+h+32*CLIENTS
    require(planned<=m and d>m and d%CLIENTS==0,'invalid local profile')
    return dict(dataset_mib=d,memory_mib=m,clients=CLIENTS,
        page_cache_mib=p,hot_cache_mib=h,planned_memory_mib=planned,
        required_free_bytes=(d*5+256)*MIB)

def plan(host_free,volume_free,vm_memory,cpus,reserve=20*GIB,max_level='L4'):
    for k,v in [('host free',host_free),('VM memory',vm_memory),('CPU',cpus),('reserve',reserve)]:
        integer(v,k)
    if volume_free is not None:integer(volume_free,'volume free')
    require(reserve>=20*GIB,'minimum local host reserve is 20 GiB')
    rows=[]
    for level in PROFILES:
        if level>max_level:break
        p=profile(level);reasons=[]
        if cpus<4:reasons.append('Docker needs at least 4 CPUs')
        if vm_memory<max(4*GIB,(p['memory_mib']+1024)*MIB):
            reasons.append('insufficient Docker memory')
        if host_free<reserve+p['required_free_bytes']:
            reasons.append('insufficient host free space with reserve')
        if volume_free is None:reasons.append('Docker volume free space not verified')
        elif volume_free<p['required_free_bytes']:reasons.append('insufficient Docker volume free space')
        rows.append(dict(level=level,**p,status='BLOCKED' if reasons else 'ELIGIBLE_PLAN_ONLY',reasons=reasons))
    return rows

def preflight(path,volume_free,reserve,max_level):
    require(not os.environ.get('DOCKER_HOST') and not os.environ.get('DOCKER_CONTEXT'),
            'explicit Docker host/context overrides unsupported')
    context=json.loads(cmd(['docker','context','inspect']))
    require(isinstance(context,list) and len(context)==1,'ambiguous Docker context')
    endpoint=context[0]['Endpoints']['docker']['Host']
    require(endpoint.startswith('unix:///'),'only Unix Docker sockets supported')
    socket=pathlib.Path(endpoint.removeprefix('unix://'))
    require(socket.is_socket(),'Docker socket not available locally')
    info=json.loads(cmd(['docker','info','--format','{{json .}}']))
    exact(info['OSType'],'linux','Docker OS')
    require(str(info['CgroupVersion'])=='2','Docker cgroup v2 required')
    # Report only selected non-secret fields. Unix socket does not prove daemon locality.
    free=shutil.disk_usage(path.resolve(strict=True)).free
    return dict(scope='LOCAL_DEVELOPMENT_ONLY',release_authorized=False,
        execution='NOT_RUN',host_path_free_bytes=free,
        volume_free_bytes_operator_observation=volume_free,
        docker={k:info.get(k) for k in ('OSType','Architecture','NCPU','MemTotal','CgroupVersion','Driver')},
        host_platform=sys.platform,host_arch=os.uname().machine,
        caveat='Advisory only; verify daemon locality, actual backing host filesystem, volume space and image platform before execution.',
        profiles=plan(free,volume_free,info['MemTotal'],info['NCPU'],reserve,max_level))

def validate_memory(row,limit,tolerance):
    for k in ('limit_bytes','swap_limit_bytes','current_bytes','peak_bytes'):
        integer(row[k],k)
    events=row['events']
    require(type(events) is dict and {'oom','oom_kill'}<=events.keys(),'missing memory events')
    for k,v in events.items():integer(v,k)
    accounting(row,limit,tolerance)

def positive(value,name):
    require(type(value) in (int,float) and math.isfinite(value) and value>0,'invalid '+name)

def validate_raw(x,level,tolerance_mib):
    require_assertions()
    require(type(tolerance_mib) is int and 0<=tolerance_mib<=4,'invalid explicit tolerance')
    p=profile(level);d=p['dataset_mib'];limit=p['memory_mib']*MIB;tolerance=tolerance_mib*MIB
    for k,v in dict(p,sha=SHA,image_revision=SHA,image_id=PHYSICAL_IMAGE,
                    storage_format='v2',complete=True,payload_pattern='shake256',
                    acknowledged_records=d,verified_records=d,
                    peak_overshoot_tolerance_bytes=tolerance).items():
        exact(x[k],v,k)
    require(not any(k in x for k in ('error','cleanup_error','cleanup_errors')),'raw report contains errors')
    exact(x['initialization']['exit_code'],0,'V2 initialization')
    expected=d*(MIB+8)+sum(len(f'data:{i}') for i in range(d))
    exact(x['logical_bytes'],expected,'logical bytes')
    require(integer(x['disk_initial']['filesystem_available_bytes'],'initial free')>=p['required_free_bytes'],'insufficient initial volume space')
    for k in ('write_seconds','verify_seconds'):positive(x[k],k)
    for k in ('initial','before_restart','restart_initial','after_restart'):
        validate_memory(x[k],limit,tolerance)
    for key,coverage in [('write_checkpoints',list(range(256,d+1,256))),
                         ('read_checkpoints',list(range(d//CLIENTS,d+1,d//CLIENTS)))]:
        points=x[key]
        exact([integer(r['records'],'checkpoint records') for r in points],coverage,key)
        previous=0
        for row in points:
            validate_memory(row['memory'],limit,tolerance)
            if key=='write_checkpoints':
                at=row['elapsed_seconds'];positive(at,'checkpoint time')
                require(previous<at<=x['write_seconds'],'invalid checkpoint order');previous=at
    for phase in ('write','read'):
        row=x[phase+'_latency'];exact(row['count'],d,'latency count')
        require('max_ms' in row and type(row['max_ms']) in (int,float),'missing maximum latency')
        latency(row,d)
    for phase in ('disk_after_write','disk_after_restart'):
        disk=x[phase]
        integer(disk['allocated_file_bytes'],'allocated bytes',1)
        integer(disk['file_length_bytes'],'file length',expected)
        integer(disk['filesystem_available_bytes'],'free bytes')
    offline=x['offline_check'];exact(offline['exit_code'],0,'offline exit')
    fields={}
    for token in offline['stdout'].split():
        k,v=token.split('=',1);require(k not in fields,'duplicate offline field');fields[k]=v
    for k,v in {'integrity':'ok','storage_format_version':'2','entries':str(d),
                'ttl_entries':'0','logical_bytes':str(expected),
                'maintenance_page_cache_configured_bytes':str(p['page_cache_mib']*MIB)}.items():
        exact(fields[k],v,k)
    return dict(scope='LOCAL_DEVELOPMENT_ONLY',release_authorized=False,
        status='RAW_CONTENT_VALIDATED',hardware_attestation='NOT_VERIFIED',
        resource_cleanup='NOT_VERIFIED',level=level,profile=p,records=d,
        write_records_per_second=d/x['write_seconds'],read_records_per_second=d/x['verify_seconds'],
        write_p99_ms=x['write_latency']['p99_ms'],read_p99_ms=x['read_latency']['p99_ms'])

def main():
    require_assertions()
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='mode',required=True)
    p=sub.add_parser('preflight');p.add_argument('--host-path',type=pathlib.Path,required=True)
    p.add_argument('--observed-volume-free-bytes',type=int)
    p.add_argument('--reserve-gib',type=int,default=20)
    p.add_argument('--max-level',choices=tuple(PROFILES),default='L4')
    v=sub.add_parser('validate');v.add_argument('--raw',type=pathlib.Path,required=True)
    v.add_argument('--level',choices=tuple(PROFILES),required=True)
    v.add_argument('--peak-tolerance-mib',type=int,default=0)
    for mode in (p,v):mode.add_argument('--output',type=pathlib.Path,required=True)
    a=parser.parse_args()
    if a.mode=='preflight':
        result=preflight(a.host_path,a.observed_volume_free_bytes,a.reserve_gib*GIB,a.max_level)
    else:
        raw,digest=report_snapshot(a.raw)
        result=validate_raw(raw,a.level,a.peak_tolerance_mib);result['raw_sha256']=digest
    with a.output.open('x') as f:json.dump(result,f,indent=2,allow_nan=False)

if __name__=='__main__':main()

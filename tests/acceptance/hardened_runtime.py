"""Exercise the actual opt-in Compose profile in an isolated project.
Scaled fixture, not production security or full-scale hardware acceptance.
"""
import argparse,datetime,json,os,pathlib,subprocess,sys,tempfile,time,uuid
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import Client
from integration.container_runtime import inspect,wait_ready,docker,MIB

ROOT=pathlib.Path(__file__).resolve().parents[2]
def require(ok,msg):
    if not ok:raise ValueError(msg)
def wait_container_health(container):
    """Require a successful Docker-managed probe from this process incarnation."""
    deadline=time.monotonic()+60
    last_status='missing'
    while time.monotonic()<deadline:
        state=inspect(container)
        require(state['State']['Running'],'container exited during healthcheck')
        health=state['State'].get('Health')
        require(isinstance(health,dict),'Docker healthcheck missing')
        last_status=health.get('Status')
        require(last_status!='unhealthy','Docker healthcheck unhealthy')
        logs=health.get('Log',[])
        if last_status=='healthy' and logs:
            sample=logs[-1]
            started=datetime.datetime.fromisoformat(state['State']['StartedAt'].replace('Z','+00:00'))
            checked=datetime.datetime.fromisoformat(sample['Start'].replace('Z','+00:00'))
            if sample.get('ExitCode')==0 and checked>=started:
                return {'status':'healthy','started_at':state['State']['StartedAt'],
                        'probe_started_at':sample['Start'],'probe_exit_code':0}
        time.sleep(.5)
    raise RuntimeError('Docker healthcheck did not produce a fresh success: '+str(last_status))

def run(image,output,storage_format='v1'):
    require(storage_format in ('v1','v2'),'invalid storage format')
    report={'sha':os.getenv('GITHUB_SHA','local'),'complete':False,'storage_format':storage_format,'scope':'isolated hardened Compose regression'}
    def save():
        tmp=output.with_suffix('.tmp');tmp.write_text(json.dumps(report,indent=2)+'\n');tmp.replace(output)
    save()
    with tempfile.TemporaryDirectory(prefix='rustcache-secret-') as temp:
        secret=pathlib.Path(temp)/'password'
        # Private host directory, disposable test-only credential; allow
        # non-root container to read bind-mounted file. Production: UID
        # ownership and mode 0400 (or controlled group) are required.
        secret.write_bytes(b'test-only\n');secret.chmod(0o444)
        project='rc-secure-'+uuid.uuid4().hex[:12]
        env={k:v for k,v in os.environ.items() if not k.startswith(('RUSTCACHE_','COMPOSE_'))}
        env.update(RUSTCACHE_IMAGE=image,RUSTCACHE_SECRET_FILE=str(secret),
                   RUSTCACHE_HOST_PORT='0',RUSTCACHE_QUOTA_MB='32',RUSTCACHE_RESERVE_MB='1')
        prefix=['docker','compose','-p',project,'-f',str(ROOT/'deploy/docker-compose.hardened.yml')]
        def compose(*args,timeout=120):
            return subprocess.check_output([*prefix,*args],env=env,cwd=ROOT,text=True,stderr=subprocess.STDOUT,timeout=timeout).strip()
        try:
            image_id=json.loads(docker('image','inspect',image))[0]['Id']
            if storage_format=='v2':
                # The isolated Compose project owns a fresh volume. Use the
                # same non-root, read-only-root service to initialize it.
                compose('run','--rm','--no-deps','-T','rustcache','--init-v2')
            compose('up','-d','--no-build','--pull','never')
            cid=compose('ps','-q','rustcache')
            require(bool(cid),'container missing')
            port=wait_ready(cid);state=inspect(cid);host=state['HostConfig']
            require(state['Image']==image_id,'wrong image')
            require(state['Config']['User']=='10001','wrong runtime UID')
            require(host['ReadonlyRootfs'] is True,'root filesystem writable')
            require(host['Memory']==host['MemorySwap']==2048*MIB,'memory/swap limit mismatch')
            require(host['NanoCpus']==4_000_000_000 and host['PidsLimit']==128,'CPU/PID limit mismatch')
            require('ALL' in host['CapDrop'],'capabilities not dropped')
            require(any(s.split(':')[0]=='no-new-privileges' for s in host['SecurityOpt']),'no-new-privileges missing')
            settings=dict(s.split('=',1) for s in state['Config']['Env'])
            require(settings.get('RUSTCACHE_STORAGE_FORMAT','v1')==storage_format,'wrong configured format')
            require('RUSTCACHE_PASSWORD' not in settings,'password in environment')
            require(settings['RUSTCACHE_PASSWORD_FILE']=='/run/secrets/rustcache_password','wrong secret path')
            health=state['Config'].get('Healthcheck',{})
            require(health.get('Test')==['CMD','/usr/local/bin/rustcache','--healthcheck','ready','127.0.0.1:8081'],'wrong healthcheck command')
            for key,value in {'Interval':15_000_000_000,'Timeout':5_000_000_000,'Retries':3,'StartPeriod':30_000_000_000}.items():
                require(health.get(key)==value,'wrong healthcheck setting: '+key)
            require(settings.get('RUSTCACHE_METRICS_ADDR')=='127.0.0.1:8081','monitoring not loopback')
            require(set(host['PortBindings'])=={'6380/tcp'},'unexpected published port')
            for kind in ('live','ready'):
                docker('exec',cid,'/usr/local/bin/rustcache','--healthcheck',kind,'127.0.0.1:8081')
            report['initial_health']=wait_container_health(cid)
            report['native_probe_checks']=['live','ready']
            save()
            mounts={m['Destination']:m for m in state['Mounts']}
            require(mounts['/run/secrets/rustcache_password']['RW'] is False,'secret mount writable')
            require(mounts['/data']['RW'] is True and mounts['/data']['Type']=='volume','data volume missing')
            require(all(m['HostIp']=='127.0.0.1' for m in state['NetworkSettings']['Ports']['6380/tcp']),'non-loopback exposure')
            status_raw=(docker('exec',cid,'rustcache','--runtime-probe','pid1-status') if storage_format=='v2' else docker('exec',cid,'cat','/proc/1/status'))
            status=dict(line.split(':',1) for line in status_raw.splitlines() if ':' in line)
            require(int(status['Uid'].split()[1])==10001,'effective UID mismatch')
            if storage_format=='v2':
                require(int(status['Gid'].split()[1])==10001,'effective GID mismatch')
            require(int(status['CapEff'].strip(),16)==0 and status['NoNewPrivs'].strip()=='1','process privileges mismatch')
            payload=b'\x00z'*524288
            with Client(port) as c:
                require(c.cmd('GET','binary')[0]=='error','unauthenticated access')
                require(c.cmd('AUTH','wrong')[0]=='error','wrong password accepted')
                require(c.cmd('AUTH','test-only')==b'OK','secret authentication failed')
                info=dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
                require(int(info.get(b'storage_format_version',b'1'))==(2 if storage_format=='v2' else 1),'wrong active backend')
                for k,v in {'planned_memory_mb':544,'memory_budget_mb':2048,'request_slot_limit':8,
                            'disk_reserve_bytes':MIB}.items():
                    require(int(info[k.encode()])==v,'effective setting mismatch: '+k)
                require(c.cmd('SET','binary',payload)==b'OK','binary write failed')
                require(c.cmd('SET','ttl','ok','EX',600)==b'OK','TTL write failed')
            compose('stop','-t','30','rustcache')
            stopped=inspect(cid)['State']
            require(stopped['ExitCode']==0 and not stopped['OOMKilled'],'unclean shutdown')
            compose('start','rustcache');port=wait_ready(cid)
            report['restart_health']=wait_container_health(cid)
            require(report['restart_health']['started_at']!=report['initial_health']['started_at'],'process incarnation did not change')
            docker('exec',cid,'/usr/local/bin/rustcache','--healthcheck','ready','127.0.0.1:8081')
            save()
            with Client(port) as c:
                require(c.cmd('AUTH','test-only')==b'OK','restart authentication failed')
                require(c.cmd('GET','binary')==payload,'binary recovery failed')
                info=dict(line.split(b':',1) for line in c.cmd('INFO').splitlines() if b':' in line)
                require(int(info.get(b'storage_format_version',b'1'))==(2 if storage_format=='v2' else 1),'wrong recovered backend')
                require(c.cmd('GET','ttl')==b'ok' and 0<c.cmd('TTL','ttl')<=600,'TTL recovery failed')
            report.update(image_id=image_id,verified_records=2,read_only_root=True,secret_read_only=True,
                          password_in_environment=False,uid=10001,memory_limit_bytes=2048*MIB,
                          memory_plan_mib=544,active_slots=8,host_binding='127.0.0.1',complete=True)
        except Exception as exc:
            report['error']=str(exc);raise
        finally:
            try:compose('down','-v','--remove-orphans',timeout=120)
            except Exception as exc:report['cleanup_error']=str(exc);report['complete']=False
            save()
    print(json.dumps(report,indent=2))
    return 0 if report['complete'] else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--image',required=True)
    p.add_argument('--output',type=pathlib.Path,default=pathlib.Path('hardened-runtime-results.json'))
    p.add_argument('--storage-format',choices=('v1','v2'),default='v1')
    a=p.parse_args();raise SystemExit(run(a.image,a.output,a.storage_format))

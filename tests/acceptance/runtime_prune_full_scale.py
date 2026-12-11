"""Manual exact-archive full-scale experiment on a dedicated Linux Docker host.

Download both artifacts from a successful, exact experiment workflow run.
No production endpoint, no image rebuild, no release authorization.
"""
import argparse,hashlib,json,math,os,pathlib,re,shutil,stat,subprocess,sys,tempfile,unittest
from live_library_observation import SHA,IMAGE,require
from runtime_prune_soak import qualify,hashfile,load

REPO='nuoinguyen/Redis-rust'
WORKFLOW='.github/workflows/v2-live-library-observation.yml'
BRANCH='experiment/v2-live-library-observation'
PRODUCER='frozen-v2-live-library-observation'
SOAK='physical-v2-experimental-soak'
# Only the reviewed producer/consumer implementation is accepted here.
EXPERIMENT_SHA='d498fa54ae75cb18ae1dd152cbd1865caf769adb'
EXPERIMENT_RUN=48685831645
PRODUCER_ARTIFACT_ID=16475115005
SOAK_ARTIFACT_ID=16476750364
SOAK_REPORT_SHA256='21ac9875ddb6852706ba3d74c0fd50f8760bde04a98e96184bd22f28c0ddea23'
SOAK_RAW_SHA256='a76015bc8744884ea193d33443cf66f534764368f530f62acbebbefaeb61b713'
PRODUCER_REPORT_SHA256='8391fbf9a36cda5729a9ea909bd61c0f07a15de267339f51445aa4ace1976aa9'
PHYSICAL_IMAGE='sha256:0f86ff3ee5363b1dac15b74f6a555a390cd797eaaa9bba4da350aeeeeef2b627'
PHYSICAL_ARCHIVE_SHA256='730e6b11644d1e98580a5835d7960e0af03fba2756756e3d76737a07c8328175'
PHYSICAL_GZIP_SHA256='d37d3708d03118bc12e2e32648a62807ec4575df6adf7a468cfc6abb20a84ccc'
PHYSICAL_SCAN_SHA256='8ed293aededdfe4cd71b9a2e1564d39050089c6787e9367a96889a7dffa34714'
MIB=1024*1024

MAX_REPORT_BYTES=16*1024*1024

def read_report_bytes(path):
    # One bounded read from a regular file. Reject final-component symlinks
    # and nonregular files before parsing; no FIFO blocking.
    require(hasattr(os,'O_NOFOLLOW') and hasattr(os,'O_NONBLOCK'),'safe file opening unsupported')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        before=os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=MAX_REPORT_BYTES,'invalid report file')
        raw=f.read(MAX_REPORT_BYTES+1)
        after=os.fstat(f.fileno())
        require(len(raw)==before.st_size<=MAX_REPORT_BYTES,'report size changed')
        require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'report changed during read')
    return raw

def strict_report_json(raw):
    require(0<len(raw)<=MAX_REPORT_BYTES,'invalid report length')
    def unique(pairs):
        obj={}
        for k,v in pairs:
            require(k not in obj,'duplicate JSON key: '+k)
            obj[k]=v
        return obj
    def finite(text):
        value=float(text)
        require(math.isfinite(value),'nonfinite JSON number')
        return value
    def invalid(text):raise ValueError('nonfinite JSON constant: '+text)
    obj=json.loads(raw.decode('utf-8'),object_pairs_hook=unique,parse_float=finite,parse_constant=invalid)
    require(type(obj) is dict,'expected JSON object')
    return obj

def report_snapshot(path):
    raw=read_report_bytes(path)
    return strict_report_json(raw),hashlib.sha256(raw).hexdigest()

def require_assertions():
    # Frozen dataset runner uses assert for payload equality and recovery
    # checks. Never accept evidence generated with disabled assertions.
    require(__debug__ and sys.flags.optimize==0,'Python assertions disabled: do not use -O or PYTHONOPTIMIZE')

def dataset_python(script):
    require_assertions()
    # -E prevents inherited PYTHONOPTIMIZE/PYTHONPATH/PYTHONHOME from
    # changing validation behavior in the frozen child interpreter.
    return [sys.executable,'-E','-B',str(script)]

def cmd(args,*,cwd=None,timeout=120):
    return subprocess.check_output(args,text=True,cwd=cwd,timeout=timeout).strip()

def docker_resources():
    # Dedicated host only. Do not infer ownership of a container/volume
    # created by another process, and never automatically remove it.
    containers=cmd(['docker','ps','-aq','--no-trunc']).splitlines()
    volumes=cmd(['docker','volume','ls','-q']).splitlines()
    require(len(containers)==len(set(containers)) and
            all(re.fullmatch('[0-9a-f]{64}',x) for x in containers),'invalid container inventory')
    require(len(volumes)==len(set(volumes)) and
            all(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]*',x) for x in volumes),'invalid volume inventory')
    return {'containers':sorted(containers),'volumes':sorted(volumes)}

def resource_delta(before,after):
    return {kind:{'added':sorted(set(after[kind])-set(before[kind])),
                  'removed':sorted(set(before[kind])-set(after[kind]))}
            for kind in ('containers','volumes')}

def validate_resource_cleanup(before,after,delta):
    for inventory in (before,after):
        require(type(inventory) is dict and set(inventory)=={'containers','volumes'},'invalid resource inventory')
        for kind,pattern in (('containers','[0-9a-f]{64}'),('volumes','[a-zA-Z0-9][a-zA-Z0-9_.-]*')):
            values=inventory[kind]
            require(type(values) is list and all(type(x) is str and re.fullmatch(pattern,x) for x in values),'invalid resource names')
            require(values==sorted(set(values)),'duplicate or unsorted resource names')
    require(before['containers']==[],'dedicated host initially had containers')
    require(delta==resource_delta(before,after),'resource delta mismatch')
    require(not any(values for row in delta.values() for values in row.values()),
            'Docker resources changed; manual inspection required')

def check_run(run,source_sha,run_id):
    require(type(run_id) is int and run_id>0 and run['id']==run_id,'run identity mismatch')
    require(source_sha==EXPERIMENT_SHA and run_id==EXPERIMENT_RUN,'unreviewed experiment identity')
    require(type(run['run_attempt']) is int and run['run_attempt']==1,'rerun not qualified: artifacts do not bind attempt')
    require(run['head_sha']==source_sha and run['head_branch']==BRANCH and run['path']==WORKFLOW,'workflow source mismatch')
    require(run['head_repository']['full_name']==REPO and run['repository']['full_name']==REPO,'repository mismatch')
    require(run['status']=='completed' and run['conclusion']=='success' and run['event']=='push','experiment workflow not successful')

def check_jobs(jobs):
    required={
        'observe':('Construct and regress physically filtered runtime without rebuilding Rust','Run actions/upload-artifact@v4'),
        'physical-soak':('Run exact retained physical image soak','Run actions/upload-artifact@v4')
    }
    for name,steps in required.items():
        matched=[j for j in jobs if j['name']==name]
        require(len(matched)==1,'missing or duplicate job: '+name)
        job=matched[0]
        require(job['status']=='completed' and job['conclusion']=='success','unsuccessful job: '+name)
        for step in steps:
            found=[s for s in job['steps'] if s['name']==step]
            require(len(found)==1 and found[0]['status']=='completed' and found[0]['conclusion']=='success','unsuccessful step: '+step)

def artifact_index(data,*,allow_expired=False):
    require(data['total_count']==len(data['artifacts']),'incomplete artifact listing')
    ids={}
    for name in (PRODUCER,SOAK):
        matched=[x for x in data['artifacts'] if x['name']==name]
        require(len(matched)==1,'missing or duplicate artifact: '+name)
        x=matched[0]
        require(type(x['expired']) is bool and (allow_expired or not x['expired']) and type(x['id']) is int and x['id']>0 and
                type(x['size_in_bytes']) is int and x['size_in_bytes']>0,'invalid artifact: '+name)
        ids[name]={'id':x['id'],'size_in_bytes':x['size_in_bytes'],'expired':x['expired']}
    require(len({v['id'] for v in ids.values()})==len(ids),'duplicate artifact identity')
    return ids

def live_index(source_sha,run_id,*,allow_expired=False):
    prefix=f'repos/{REPO}/actions/runs/{run_id}'
    run=json.loads(cmd(['gh','api',prefix]));check_run(run,source_sha,run_id)
    job_data=json.loads(cmd(['gh','api',prefix+'/jobs?per_page=100']))
    require(job_data['total_count']==len(job_data['jobs']),'incomplete job listing')
    check_jobs(job_data['jobs'])
    artifacts=json.loads(cmd(['gh','api',prefix+'/artifacts?per_page=100']))
    index=artifact_index(artifacts,allow_expired=allow_expired)
    require(index[PRODUCER]['id']==PRODUCER_ARTIFACT_ID and index[SOAK]['id']==SOAK_ARTIFACT_ID,'unreviewed producer or soak artifact')
    return index

def download(root,source_sha,run_id):
    index=live_index(source_sha,run_id)
    for name,folder in ((PRODUCER,'producer'),(SOAK,'soak')):
        dest=root/folder;dest.mkdir(mode=0o700)
        cmd(['gh','run','download',str(run_id),'--repo',REPO,'--name',name,'--dir',str(dest)],timeout=600)
    # Reject run or artifact replacement across name-based downloads.
    require(live_index(source_sha,run_id)==index,'artifact identity changed during download')
    return {name:record['id'] for name,record in index.items()}

def reviewed_soak_hashes(wrapper,raw):
    require(wrapper==SOAK_REPORT_SHA256 and raw==SOAK_RAW_SHA256,'unreviewed soak report bytes')

def verify_soak(root,producer,producer_path,paired,source_sha,run_id):
    from audited_soak import bind_report
    result_path=root/'physical-soak-experiment.json';result=load(result_path)
    for k,v in {
        'candidate_sha':SHA,'experiment_source_sha':source_sha,'experiment_run_id':run_id,
        'complete':True,'release_authorized':False,'image_id':producer['image_id'],
        'archive_sha256':producer['archive_sha256'],'retained_archive_sha256':producer['retained_archive']['sha256'],
        'derived_scan_sha256':paired['derived']['scan_sha256'],'producer_report_sha256':hashfile(producer_path),
        'paired_rescan_sha256':producer['paired_rescan_sha256'],'security_status':paired['derived']['status']
    }.items():
        require(type(result[k]) is type(v) and result[k]==v,'soak binding mismatch: '+k)
    require(not any(k in result for k in ('error','cleanup_error','cleanup_errors')),'soak reported errors')
    raw_path=root/'physical-soak.raw.json';raw=load(raw_path);h=hashfile(raw_path)
    reviewed_soak_hashes(hashfile(result_path),h)
    require(h==result['raw_sha256'],'raw soak hash mismatch')
    validated=bind_report(raw,{'image_id':producer['image_id'],'image_archive_sha256':producer['archive_sha256'],
                               'scan_sha256':paired['derived']['scan_sha256']},SHA,run_id,h)
    require(validated['operations']==result['operations'] and validated['verified_records']==result['verified_records'],'soak counters mismatch')
    return hashfile(result_path),h

def validate_dataset(value,image_id,tolerance):
    require_assertions()
    from full_scale import validate_report
    require(value['image_id']==image_id and value['image_revision']==SHA,'full-scale image identity mismatch')
    return validate_report(value,SHA,tolerance*MIB,'v2')

def reviewed_physical(producer,paired):
    require(producer['image_id']==PHYSICAL_IMAGE,'unreviewed physical image')
    require(producer['archive_sha256']==PHYSICAL_ARCHIVE_SHA256,'unreviewed archive')
    require(producer['retained_archive']['sha256']==PHYSICAL_GZIP_SHA256,'unreviewed compressed archive')
    require(paired['derived']['scan_sha256']==PHYSICAL_SCAN_SHA256,'unreviewed derived scan')

EVIDENCE_FILES=tuple('producer/prune-experiment/'+name for name in (
    'prune-experiment.json','physical-image.tar.gz','paired-rescan.json',
    'parent-rescan.json','derived-rescan.json','hardened.json','dataset.json','mixed.json'
)) + ('soak/physical-soak-experiment.json','soak/physical-soak.raw.json')

def check_evidence_paths(root):
    require(root.is_dir() and not root.is_symlink(),'invalid evidence root')
    for name in EVIDENCE_FILES:
        p=root
        parts=pathlib.PurePosixPath(name).parts
        for part in parts[:-1]:
            p=p/part
            require(p.is_dir() and not p.is_symlink(),'invalid evidence directory: '+str(p))
        p=p/parts[-1]
        require(p.is_file() and not p.is_symlink(),'invalid evidence file: '+str(p))
        limit=64*1024*1024 if p.suffix=='.gz' else 16*1024*1024
        require(0<p.stat().st_size<=limit,'invalid evidence file size: '+str(p))

def verify_evidence_files(root,source_sha,run_id,report):
    check_evidence_paths(root)
    p=root/'producer'/'prune-experiment'
    require(hashfile(p/'prune-experiment.json')==PRODUCER_REPORT_SHA256,'unreviewed producer report')
    producer,archive,paired,tag=qualify(p,source_sha,run_id)
    reviewed_physical(producer,paired)
    soak_hash,raw_hash=verify_soak(root/'soak',producer,p/'prune-experiment.json',paired,source_sha,run_id)
    report.update(image_id=producer['image_id'],archive_sha256=producer['archive_sha256'],
                  retained_archive_sha256=producer['retained_archive']['sha256'],
                  derived_scan_sha256=paired['derived']['scan_sha256'],
                  security_status=paired['derived']['status'],
                  producer_report_sha256=hashfile(p/'prune-experiment.json'),
                  soak_report_sha256=soak_hash,raw_soak_sha256=raw_hash,
                  evidence_verification='PASS')
    return producer,archive,tag

def stage_retained(source,destination):
    check_evidence_paths(source)
    # Copy only the ten expected files into the private output tree.
    # All copied bytes, rather than the original mutable paths, are verified.
    for name in EVIDENCE_FILES:
        src=source/name;dst=destination/name
        dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        limit=64*1024*1024 if src.suffix=='.gz' else 16*1024*1024
        with src.open('rb') as f,dst.open('xb') as out:
            size=0
            while block:=f.read(1024*1024):
                size+=len(block)
                require(size<=limit,'retained file exceeds limit')
                out.write(block)
        require(size>0,'empty retained file')
    check_evidence_paths(destination)

def collect_evidence(output,source_sha,run_id,report,*,retained=None):
    if retained is None:
        report['artifact_ids']=download(output,source_sha,run_id)
        result=verify_evidence_files(output,source_sha,run_id,report)
        report['provenance_verification']='LIVE_GITHUB_PASS'
        return result
    index=live_index(source_sha,run_id,allow_expired=True)
    stage_retained(retained,output)
    result=verify_evidence_files(output,source_sha,run_id,report)
    require(live_index(source_sha,run_id,allow_expired=True)==index,'artifact identity changed during retained verification')
    report['artifact_ids']={name:record['id'] for name,record in index.items()}
    report['artifact_expired']={name:record['expired'] for name,record in index.items()}
    report['provenance_verification']='LIVE_GITHUB_PINNED_RETAINED_PASS'
    return result

def run(a):
    require_assertions()
    require(a.source_sha==EXPERIMENT_SHA and a.run_id==EXPERIMENT_RUN,'unreviewed experiment identity')
    require(a.verify_only or a.dedicated_disposable_host,'explicit dedicated disposable host confirmation required')
    require(a.offline_evidence is None or a.verify_only,'offline evidence is verification-only, not hardware authorization')
    require(not (a.offline_evidence is not None and a.retained_evidence is not None),'choose only one evidence source')
    require(0<=a.peak_tolerance_mib<=4,'invalid peak tolerance')
    require(not a.verify_only or a.peak_tolerance_mib==0,'peak tolerance does not apply to evidence-only mode')
    require(a.verify_only or sys.platform=='linux','Linux host required')
    candidate=a.candidate.resolve(strict=True)
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),'frozen checkout not clean')
    sys.path[:0]=[str(candidate/'tests'),str(candidate/'tests/acceptance')]
    from full_scale import DATASET,MEMORY,CLIENTS,PAGE,HOT,FLOOR
    output=a.output.resolve()
    require(not output.is_relative_to(candidate),'evidence must be outside frozen checkout')
    offline=None;retained=None
    for source,kind in ((a.offline_evidence,'offline'),(a.retained_evidence,'retained')):
        if source is None:continue
        require(not source.is_symlink(),'symlink evidence root')
        resolved=source.resolve(strict=True)
        require(not output.is_relative_to(resolved) and not resolved.is_relative_to(output),'evidence input and output must be separate')
        if kind=='offline':offline=resolved
        else:retained=resolved
    output.mkdir(mode=0o700)
    report={'candidate_sha':SHA,'experiment_source_sha':a.source_sha,'experiment_run_id':a.run_id,
            'status':'EXPERIMENT_ONLY','complete':False,'release_authorized':False,
            'mode':'EVIDENCE_ONLY' if a.verify_only else 'FULL_SCALE',
            'evidence_verification':'NOT_RUN','dataset_execution':'NOT_RUN',
            'scope':'full-scale dataset on exact retained physical image; native NVMe and manual security approval separate'}
    tag=None;loaded=False;baseline=None
    try:
        if a.verify_only:
            report['scope']='artifact provenance and evidence verification only; no hardware execution'
            if offline is not None:
                report['mode']='OFFLINE_EVIDENCE_ONLY'
                report['scope']='pinned content verification only; no live GitHub provenance or hardware execution'
                report['pinned_artifact_ids']={PRODUCER:PRODUCER_ARTIFACT_ID,SOAK:SOAK_ARTIFACT_ID}
                report['provenance_verification']='NOT_CHECKED_OFFLINE'
                verify_evidence_files(offline,a.source_sha,a.run_id,report)
            else:
                collect_evidence(output,a.source_sha,a.run_id,report,retained=retained)
            report['complete']=True
            return
        require(not os.environ.get('DOCKER_HOST') and not os.environ.get('DOCKER_CONTEXT'),'explicit remote Docker configuration not supported')
        context=json.loads(cmd(['docker','context','inspect']))[0]
        require(context['Endpoints']['docker']['Host']=='unix:///var/run/docker.sock','local Docker socket required')
        info=json.loads(cmd(['docker','info','--format','{{json .}}']))
        require(info['OSType']=='linux' and str(info['CgroupVersion'])=='2','Linux Docker cgroup v2 required')
        require(info['MemTotal']>=4*1024*MIB and info['NCPU']>=4,'insufficient dedicated host capacity')
        report['host_inventory']={k:info.get(k) for k in ('Name','OperatingSystem','KernelVersion','NCPU','MemTotal','Driver','DockerRootDir')}
        # Actual free space in the disposable volume is checked again by
        # the frozen dataset runner before it starts writing.
        report['required_volume_free_bytes']=FLOOR
        producer,archive,tag=collect_evidence(output,a.source_sha,a.run_id,report,retained=retained)
        baseline=docker_resources()
        report['docker_resources_before']=baseline
        require(not baseline['containers'],'dedicated Docker host must contain no containers (including stopped)')
        iid=producer['image_id']
        # Do not overwrite an existing tag on the dedicated host.
        existing=cmd(['docker','image','ls','--filter','reference='+tag,'--format','{{.ID}}'])
        require(not existing,'experiment tag already exists')
        subprocess.run(['docker','load','-i',str(archive)],check=True,timeout=600);loaded=True
        image=json.loads(cmd(['docker','image','inspect',tag]))[0]
        require(image['Id']==iid and image['RootFS']['Layers']==producer['diff_ids'] and
                image['Config']['Labels']['org.opencontainers.image.revision']==SHA,'loaded image identity mismatch')
        raw=output/'physical-full-scale.raw.json'
        env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
        env['GITHUB_SHA']=SHA
        report['dataset_execution']='RUNNING'
        with (output/'dataset.log').open('x') as log:
            subprocess.run([*dataset_python(candidate/'tests/dataset_stress.py'),
                            '--image',iid,'--storage-format','v2','--require-image-revision',
                            '--dataset-mib',str(DATASET),'--memory-mib',str(MEMORY),'--clients',str(CLIENTS),
                            '--payload-pattern','shake256','--page-cache-mib',str(PAGE),'--hot-cache-mib',str(HOT),
                            '--max-peak-overshoot-mib',str(a.peak_tolerance_mib),'--output',str(raw)],
                           cwd=candidate,env=env,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=14400)
        dataset,dataset_hash=report_snapshot(raw)
        report['dataset_evidence']=validate_dataset(dataset,iid,a.peak_tolerance_mib)
        report['dataset_sha256']=dataset_hash
        report['dataset_execution']='PASS'
        report['complete']=True
    except BaseException as exc:
        if report['dataset_execution']=='RUNNING':report['dataset_execution']='FAIL'
        if report['evidence_verification']!='PASS':report['evidence_verification']='FAIL'
        report['error']=str(exc);raise
    finally:
        error=None
        if loaded:
            try:subprocess.run(['docker','image','rm',tag],check=True,timeout=120)
            except Exception as exc:error=str(exc);report.update(complete=False,cleanup_error=error)
        if baseline is not None:
            try:
                after=docker_resources()
                delta=resource_delta(baseline,after)
                report.update(docker_resources_after=after,docker_resource_delta=delta)
                validate_resource_cleanup(baseline,after,delta)
                report['resource_cleanup']='PASS'
            except Exception as exc:
                report.update(complete=False,resource_cleanup='FAIL',resource_cleanup_error=str(exc))
                error=error or str(exc)
        if error and report['dataset_execution']=='PASS':report['dataset_execution']='FAIL'
        name='physical-evidence-verification.json' if a.verify_only else 'physical-full-scale-experiment.json'
        with (output/name).open('x') as f:json.dump(report,f,indent=2,allow_nan=False)
        if error:raise RuntimeError(error)

class Tests(unittest.TestCase):
    def test_report_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);p=root/'report.json'
            data=b'{"complete":true,"rows":[1,2.5]}'
            p.write_bytes(data)
            obj,h=report_snapshot(p)
            self.assertEqual(obj,{'complete':True,'rows':[1,2.5]})
            self.assertEqual(h,hashlib.sha256(data).hexdigest())
            # A later write must not change the hash of the parsed snapshot.
            p.write_bytes(b'{"complete":false}')
            self.assertEqual(h,hashlib.sha256(data).hexdigest())
            for raw in (b'{"complete":false,"complete":true}',b'{"nested":{"x":1,"x":2}}',
                        b'{"x":NaN}',b'{"x":Infinity}',b'{"x":1e999}',b'[]',b''):
                p.write_bytes(raw)
                with self.assertRaises(ValueError):report_snapshot(p)
            link=root/'link';link.symlink_to(p)
            with self.assertRaises(OSError):report_snapshot(link)
            if hasattr(os,'mkfifo'):
                fifo=root/'fifo';os.mkfifo(fifo)
                with self.assertRaises(ValueError):report_snapshot(fifo)
            with p.open('wb') as f:f.truncate(MAX_REPORT_BYTES+1)
            with self.assertRaises(ValueError):report_snapshot(p)
    def test_child_assertions(self):
        env={**os.environ,'PYTHONOPTIMIZE':'1','PYTHONPATH':'/invalid-inherited-path'}
        with tempfile.TemporaryDirectory() as tmp:
            script=pathlib.Path(tmp)/'assertion_probe.py'
            script.write_text('assert False, "assertions active"\n')
            result=subprocess.run(dataset_python(script),env=env,capture_output=True,text=True,timeout=10)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('AssertionError: assertions active',result.stderr)
        for flag in ('-O','-OO'):
            result=subprocess.run([sys.executable,'-E',flag,'-B',str(pathlib.Path(__file__).resolve()),
                                   '--self-test'],capture_output=True,text=True,timeout=15)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('Python assertions disabled',result.stderr)
    def test_resource_cleanup(self):
        before={'containers':[],'volumes':['existing']}
        clean={'containers':[],'volumes':['existing']}
        validate_resource_cleanup(before,clean,resource_delta(before,clean))
        for after in ({'containers':['a'*64],'volumes':['existing']},
                      {'containers':[],'volumes':['existing','leftover']},
                      {'containers':[],'volumes':[]}):
            with self.assertRaises(ValueError):
                validate_resource_cleanup(before,after,resource_delta(before,after))
        busy={'containers':['b'*64],'volumes':[]}
        with self.assertRaises(ValueError):
            validate_resource_cleanup(busy,busy,resource_delta(busy,busy))
        with self.assertRaises(ValueError):
            validate_resource_cleanup(before,clean,{'containers':{},'volumes':{}})
        for invalid in ({'containers':[],'volumes':['existing','existing']},
                        {'containers':[],'volumes':'existing'},
                        {'containers':[],'volumes':['bad/name']},
                        {'containers':[],'volumes':['existing'],'extra':[]}):
            with self.assertRaises(ValueError):validate_resource_cleanup(invalid,invalid,resource_delta(before,clean))
    def test_run_identity(self):
        sha=EXPERIMENT_SHA;rid=EXPERIMENT_RUN
        run={'id':rid,'head_sha':sha,'head_branch':BRANCH,'path':WORKFLOW,'head_repository':{'full_name':REPO},
             'repository':{'full_name':REPO},'status':'completed','conclusion':'success','event':'push','run_attempt':1}
        check_run(run,sha,rid)
        for change in ({'id':2},{'head_sha':'b'*40},{'head_branch':'master'},{'path':'other'},
                       {'conclusion':'failure'},{'status':'in_progress'},{'repository':{'full_name':'other/repo'}},
                       {'run_attempt':2},{'run_attempt':True}):
            with self.assertRaises(ValueError):check_run(dict(run,**change),sha,rid)
        with self.assertRaises(ValueError):check_run(dict(run,head_sha='b'*40),'b'*40,rid)
    def test_artifact_index(self):
        p={'name':PRODUCER,'id':11,'size_in_bytes':100,'expired':False}
        q={'name':SOAK,'id':12,'size_in_bytes':100,'expired':False}
        def data(rows):return {'total_count':len(rows),'artifacts':rows}
        self.assertEqual(artifact_index(data([p,q]))[SOAK]['id'],12)
        for rows in ([p],[p,q,p],[p,dict(q,id=11)],[p,dict(q,expired=True)],[p,dict(q,size_in_bytes=0)]):
            with self.assertRaises(ValueError):artifact_index(data(rows))
    def test_retained_expired_index(self):
        p={'name':PRODUCER,'id':PRODUCER_ARTIFACT_ID,'size_in_bytes':100,'expired':True}
        q={'name':SOAK,'id':SOAK_ARTIFACT_ID,'size_in_bytes':100,'expired':False}
        rows={'total_count':2,'artifacts':[p,q]}
        with self.assertRaises(ValueError):artifact_index(rows)
        self.assertTrue(artifact_index(rows,allow_expired=True)[PRODUCER]['expired'])
        with self.assertRaises(ValueError):artifact_index({'total_count':1,'artifacts':[p]},allow_expired=True)
    def test_stage_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);src=root/'input';dst=root/'output'
            for name in EVIDENCE_FILES:
                p=src/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(name.encode())
            dst.mkdir()
            stage_retained(src,dst)
            for name in EVIDENCE_FILES:self.assertEqual((src/name).read_bytes(),(dst/name).read_bytes())
            with self.assertRaises(FileExistsError):stage_retained(src,dst)
    def test_offline_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            for name in EVIDENCE_FILES:
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'x')
            check_evidence_paths(root)
            p=root/EVIDENCE_FILES[0];p.unlink()
            with self.assertRaises(ValueError):check_evidence_paths(root)
            p.symlink_to(root/EVIDENCE_FILES[1])
            with self.assertRaises(ValueError):check_evidence_paths(root)
            p.unlink();p.touch()
            with self.assertRaises(ValueError):check_evidence_paths(root)
    def test_soak_pin(self):
        reviewed_soak_hashes(SOAK_REPORT_SHA256,SOAK_RAW_SHA256)
        for pair in (('0'*64,SOAK_RAW_SHA256),(SOAK_REPORT_SHA256,'0'*64)):
            with self.assertRaises(ValueError):reviewed_soak_hashes(*pair)
    def test_physical_pin(self):
        p={'image_id':PHYSICAL_IMAGE,'archive_sha256':PHYSICAL_ARCHIVE_SHA256,
           'retained_archive':{'sha256':PHYSICAL_GZIP_SHA256}}
        scan={'derived':{'scan_sha256':PHYSICAL_SCAN_SHA256}}
        reviewed_physical(p,scan)
        for bad in ({'image_id':IMAGE},{'archive_sha256':'0'*64},{'retained_archive':{'sha256':'0'*64}}):
            with self.assertRaises(ValueError):reviewed_physical(dict(p,**bad),scan)
        with self.assertRaises(ValueError):reviewed_physical(p,{'derived':{'scan_sha256':'0'*64}})
    def test_job_gate(self):
        def job(name,step):
            return {'name':name,'status':'completed','conclusion':'success',
                    'steps':[{'name':s,'status':'completed','conclusion':'success'} for s in (step,'Run actions/upload-artifact@v4')]}
        jobs=[job('observe','Construct and regress physically filtered runtime without rebuilding Rust'),
              job('physical-soak','Run exact retained physical image soak')]
        check_jobs(jobs)
        with self.assertRaises(ValueError):check_jobs(jobs[:1])
        with self.assertRaises(ValueError):check_jobs(jobs+[jobs[0]])
        jobs[1]['steps'][1]['conclusion']='failure'
        with self.assertRaises(ValueError):check_jobs(jobs)

if __name__=='__main__':
    require_assertions()
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=pathlib.Path);p.add_argument('--source-sha');p.add_argument('--run-id',type=int)
    p.add_argument('--output',type=pathlib.Path);p.add_argument('--peak-tolerance-mib',type=int,default=0)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--dedicated-disposable-host',action='store_true')
    mode.add_argument('--verify-only',action='store_true')
    p.add_argument('--offline-evidence',type=pathlib.Path,help='read-only extracted evidence directory; verify-only mode')
    p.add_argument('--retained-evidence',type=pathlib.Path,help='pinned local bundle with mandatory live workflow and artifact metadata validation')
    p.add_argument('--self-test',action='store_true')
    a=p.parse_args()
    if a.self_test:unittest.main(argv=[sys.argv[0]])
    else:
        p.error('candidate, source SHA, run ID and output required') if None in (a.candidate,a.source_sha,a.run_id,a.output) else run(a)

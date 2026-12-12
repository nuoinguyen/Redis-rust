"""Construct a disposable OCI whiteout experiment from the audited V2 image.
Lower layers retain removed bytes. This is not a production candidate or
proof of a smaller distribution archive. Never changes the frozen image.
"""
import argparse,hashlib,io,json,os,pathlib,posixpath,subprocess,sys,tarfile,tempfile,unittest,uuid
from live_library_observation import SHA,RUN,IMAGE,require,digest
from runtime_prune_plan import inventory,plan,TARGETS,path_key

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def member(tar,name,data):
    entry=tarfile.TarInfo(name);entry.size=len(data);entry.mode=0o644
    tar.addfile(entry,io.BytesIO(data))
def whiteout_layer(paths):
    out=io.BytesIO();seen=set()
    with tarfile.open(fileobj=out,mode='w',format=tarfile.USTAR_FORMAT) as t:
        for row in sorted(paths,key=lambda r:r['path']):
            path=row['path'];parent,leaf=posixpath.split(path)
            require(path==path_key(path) and bool(parent) and leaf not in ('','.','..') and not leaf.startswith('.wh.'),'invalid removal path')
            require(row['package'] in TARGETS and row['kind'] in ('file','symlink'),'invalid removal item')
            name=posixpath.join(parent,'.wh.'+leaf)
            require(name not in seen,'duplicate whiteout');seen.add(name)
            member(t,name,b'')
    require(bool(seen),'empty removal plan')
    return out.getvalue()
def derive(archive,summary,removal,destination,tag):
    layer=whiteout_layer(removal['paths']);diff='sha256:'+hashlib.sha256(layer).hexdigest()
    with tarfile.open(archive,'r:gz') as source,tarfile.open(destination,'x',format=tarfile.PAX_FORMAT) as out:
        manifests=json.load(source.extractfile('manifest.json'))
        require(len(manifests)==1,'manifest count');m=manifests[0]
        configraw=source.extractfile(m['Config']).read()
        require('sha256:'+hashlib.sha256(configraw).hexdigest()==IMAGE,'wrong config')
        cfg=json.loads(configraw);ids=cfg['rootfs']['diff_ids']
        require(ids==summary['archive_identity']['diff_ids'] and len(ids)==len(m['Layers']),'wrong layers')
        names=[]
        for i,(name,expected) in enumerate(zip(m['Layers'],ids)):
            obj=source.getmember(name)
            require(obj.isfile(),'nonregular layer')
            with source.extractfile(obj) as f:require('sha256:'+digest(f)==expected,'layer digest mismatch')
            dest=f'layers/{i:03}.tar';item=tarfile.TarInfo(dest);item.size=obj.size
            with source.extractfile(obj) as f:out.addfile(item,f)
            names.append(dest)
        names.append('layers/whiteouts.tar');member(out,names[-1],layer)
        cfg['rootfs']['diff_ids']=ids+[diff]
        cfg.setdefault('history',[]).append({'created_by':'RustCache review-only package whiteout experiment'})
        labels=cfg['config'].setdefault('Labels',{})
        labels['org.rustcache.runtime.experiment']='gcc-optional-whiteouts'
        labels['org.rustcache.runtime.parent-image']=IMAGE
        raw=canonical(cfg);image_id='sha256:'+hashlib.sha256(raw).hexdigest()
        config=image_id.split(':')[1]+'.json';member(out,config,raw)
        member(out,'manifest.json',canonical([{'Config':config,'RepoTags':[tag],'Layers':names}]))
    return image_id,ids+[diff],diff
def verify_export(export,removed,retained):
    seen=set();verified=set()
    with tarfile.open(export,'r:') as t:
        for entry in t:
            p=path_key(entry.name)
            require(p not in removed,'removed file remains visible: '+p)
            if p in retained:
                require(p not in seen and entry.isfile(),'invalid retained file: '+p)
                with t.extractfile(entry) as f:require(digest(f)==retained[p],'retained file changed: '+p)
                verified.add(p)
            seen.add(p)
    require(verified==set(retained),'retained file missing')
def command(args,timeout=300):
    return subprocess.check_output(args,text=True,stderr=subprocess.STDOUT,timeout=timeout).strip()
def run(a):
    sys.path[:0]=[str(a.candidate/'tests'),str(a.candidate/'tests/acceptance')]
    import audited_soak
    import image_audit
    from v2_release_gate import hardened,dataset,mixed
    summary,archive=audited_soak.qualify(SHA,RUN,a.audit)
    scan=(a.audit/'scan.json').read_bytes()
    require(hashlib.sha256(scan).hexdigest()==summary['scan_sha256'],'scan digest')
    reviewraw=(a.review/'advisory-review.json').read_bytes()
    obs=json.loads((a.review/'runtime-observation.json').read_bytes())
    require(obs['complete'] is True and hashlib.sha256(reviewraw).hexdigest()==obs['advisory_review_sha256'],'advisory report binding')
    rows=inventory(archive,summary)
    removal=plan(json.loads(scan),summary,rows,json.loads(reviewraw))
    removal['review_sha256']=hashlib.sha256(reviewraw).hexdigest()
    require(removal==json.loads((a.review/'package-removal-plan.json').read_bytes()),'plan reconstruction mismatch')
    require(not a.retain or (a.physical and a.scanner is not None),'retention requires physical paired scan')
    if a.retain:
        import re
        require(re.fullmatch('[0-9a-f]{40}',os.environ.get('GITHUB_SHA','')) is not None,'missing experiment source SHA')
        require(int(os.environ.get('GITHUB_RUN_ID','0'))>0,'missing experiment run')
    a.output.mkdir(mode=0o700)
    report={'candidate_sha':SHA,'parent_image_id':IMAGE,'audit_run_id':RUN,'complete':False,'release_authorized':False,
            'status':'EXPERIMENT_ONLY','source_scan_sha256':summary['scan_sha256'],
            'removal_plan_sha256':hashlib.sha256((a.review/'package-removal-plan.json').read_bytes()).hexdigest(),
            'scope':'visible-filesystem removal via whiteout layer; lower layers retain payload; experimental paired scan only, no release approval'}
    tag='rustcache-prune-experiment:'+uuid.uuid4().hex;loaded=False;cid=None
    try:
        with tempfile.TemporaryDirectory(prefix='rc-prune-') as tmp:
            root=pathlib.Path(tmp);derived=root/'derived.tar'
            if a.physical:
                from runtime_prune_physical import physical_derive
                iid,layers,physical=physical_derive(archive,summary,removal,derived,tag,rows)
                report['physical_layer_verification']=physical
                report['scope']='physically filtered source layers; experimental regression and paired OS scan only, no release approval'
            else:
                iid,layers,diff=derive(archive,summary,removal,derived,tag)
                report['whiteout_diff_id']=diff
            report.update(image_id=iid,archive_sha256=None)
            with derived.open('rb') as f:report['archive_sha256']=digest(f)
            command(['docker','load','-i',str(derived)]);loaded=True
            actual=json.loads(command(['docker','image','inspect',tag]))[0]
            require(actual['Id']==iid and actual['RootFS']['Layers']==layers,'derived image mismatch')
            require(actual['Config']['Labels']['org.opencontainers.image.revision']==SHA and actual['Config']['User']=='10001','runtime identity')
            cid=command(['docker','create','--network','none',iid])
            exported=root/'export.tar'
            command(['docker','export','-o',str(exported),cid])
            removed={r['path'] for r in removal['paths']}
            # Verify retained package payloads, build evidence, executable
            # and account files. Docker-managed /data and /etc/hosts etc
            # are deliberately outside this verification scope.
            retained={p:r['sha256'] for p,r in rows.items() if p not in removed and r['kind']=='file' and
                      (p.startswith(('usr/','var/lib/dpkg/')) or p in ('etc/passwd','etc/group'))}
            verify_export(exported,removed,retained)
            command(['docker','rm','-v',cid]);cid=None
            report['removed_visible_paths']=len(removed);report['verified_retained_files']=len(retained)
            env={**os.environ,'GITHUB_SHA':SHA}
            for script,name,flags,check,timeout in (
                ('tests/acceptance/hardened_runtime.py','hardened.json',[],hardened,300),
                ('tests/dataset_stress.py','dataset.json',['--dataset-mib','320','--memory-mib','256','--max-peak-overshoot-mib','4','--payload-pattern','shake256','--require-image-revision'],dataset,600),
                ('tests/mixed_stress.py','mixed.json',['--seconds','65','--require-image-revision'],lambda x:mixed(x,65),600)):
                dest=a.output/name
                subprocess.run([sys.executable,str(a.candidate/script),'--image',iid,'--storage-format','v2','--output',str(dest),*flags],
                               env=env,cwd=a.candidate,check=True,timeout=timeout)
                raw=dest.read_bytes();value=json.loads(raw)
                require(value['complete'] is True and value['sha']==SHA and value['image_id']==iid,'regression report identity')
                check(value)
                report.setdefault('regressions',{})[name]=hashlib.sha256(raw).hexdigest()
            if a.scanner is not None:
                from runtime_prune_rescan import rescan
                paired=rescan(a.scanner,archive,derived,summary,iid,layers,a.output,physical=a.physical)
                require(paired['complete'] is True,'paired scan incomplete')
                report['paired_rescan_sha256']=hashlib.sha256((a.output/'paired-rescan.json').read_bytes()).hexdigest()
            if a.retain:
                report.update(experiment_source_sha=os.environ['GITHUB_SHA'],
                              experiment_run_id=int(os.environ['GITHUB_RUN_ID']),diff_ids=layers)
                report['retained_archive']=image_audit.retain_archive(derived,a.output/'physical-image.tar.gz',report['archive_sha256'])
            report['complete']=True
    except Exception as exc:
        report['error']=str(exc);raise
    finally:
        errors=[]
        if cid:
            try:command(['docker','rm','-f','-v',cid])
            except Exception as exc:errors.append(str(exc))
        if loaded:
            try:command(['docker','image','rm',tag])
            except Exception as exc:errors.append(str(exc))
        if errors:report.update(complete=False,cleanup_errors=errors)
        with (a.output/'prune-experiment.json').open('x') as f:json.dump(report,f,indent=2,allow_nan=False)
        if errors:raise RuntimeError('experiment cleanup failed')
class Tests(unittest.TestCase):
    def test_whiteouts(self):
        paths=[{'path':'usr/lib/libgomp.so.1','package':'libgomp1','kind':'symlink'}]
        with tarfile.open(fileobj=io.BytesIO(whiteout_layer(paths)),mode='r:') as t:
            self.assertEqual(t.getnames(),['usr/lib/.wh.libgomp.so.1'])
        for bad in (paths*2,[dict(paths[0],path='../escape')],[dict(paths[0],package='libc6')],[dict(paths[0],kind='directory')]):
            with self.assertRaises(ValueError):whiteout_layer(bad)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','audit','review','output'):p.add_argument('--'+name,type=pathlib.Path)
    p.add_argument('--scanner',type=pathlib.Path)
    p.add_argument('--physical',action='store_true')
    p.add_argument('--retain',action='store_true')
    p.add_argument('--self-test',action='store_true');a=p.parse_args()
    if a.self_test:unittest.main(argv=[sys.argv[0]])
    else:run(a)

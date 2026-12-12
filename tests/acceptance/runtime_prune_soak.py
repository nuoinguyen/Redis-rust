"""Soak the exact retained physical experiment archive, never rebuild it.

The producer and consumer are separate jobs of the same experiment run.
Results are NOT the production candidate's audited-soak evidence.
"""
import argparse,hashlib,json,os,pathlib,re,subprocess,sys,tarfile,unittest
from live_library_observation import SHA,IMAGE,require,digest
from runtime_prune_plan import inventory

def hashfile(path):
    require(path.is_file() and not path.is_symlink(),'missing regular artifact: '+str(path))
    with path.open('rb') as f:return digest(f)

def load(path):
    hashfile(path)
    return json.loads(path.read_bytes())

def identity(report,source_sha,run_id):
    require(re.fullmatch('[0-9a-f]{40}',source_sha) is not None,'invalid experiment source SHA')
    require(type(run_id) is int and run_id>0,'invalid experiment run ID')
    require(report['complete'] is True and report['release_authorized'] is False and report['status']=='EXPERIMENT_ONLY','incomplete experiment')
    require(report['candidate_sha']==SHA and report['parent_image_id']==IMAGE,'wrong parent candidate')
    require(report['experiment_source_sha']==source_sha and report['experiment_run_id']==run_id,'wrong experiment source')
    require(re.fullmatch(r'sha256:[0-9a-f]{64}',report['image_id']) is not None and report['image_id']!=IMAGE,'invalid derived image')
    require(bool(report['physical_layer_verification']['changed_layers']),'not physical experiment')
    require(not any(k in report for k in ('error','cleanup_errors')),'producer reported errors')

def qualify(root,source_sha,run_id):
    import image_audit as audit
    from runtime_prune_rescan import compare
    from v2_release_gate import hardened,dataset,mixed
    p=root/'prune-experiment.json';report=load(p)
    identity(report,source_sha,run_id)
    iid=report['image_id'];layers=report['diff_ids']
    descriptor=report['retained_archive']
    require(descriptor['name']=='physical-image.tar.gz','invalid archive name')
    archive=root/descriptor['name']
    require(hashfile(archive)==descriptor['sha256'] and archive.stat().st_size==descriptor['bytes'],'retained archive mismatch')
    require(audit.archive_payload_digest(archive)==descriptor['uncompressed_sha256']==report['archive_sha256'],'raw archive digest mismatch')
    with tarfile.open(archive,'r:gz') as t:
        manifests=json.load(t.extractfile('manifest.json'))
        require(len(manifests)==1,'manifest count')
        cfg=json.load(t.extractfile(manifests[0]['Config']))
        tags=manifests[0]['RepoTags']
        require(len(tags)==1 and re.fullmatch(r'rustcache-prune-experiment:[0-9a-f]{32}',tags[0]) is not None,'unexpected archive tag')
        tag=tags[0]
        require(cfg['config']['Labels']['org.opencontainers.image.revision']==SHA and
                cfg['config']['Labels']['org.rustcache.runtime.experiment']=='gcc-optional-physical' and
                cfg['config']['Labels']['org.rustcache.runtime.parent-image']==IMAGE and cfg['config']['User']=='10001','archive runtime configuration mismatch')
    inventory(archive,{'archive_identity':{'diff_ids':layers}},image_id=iid)
    paired_path=root/'paired-rescan.json'
    require(hashfile(paired_path)==report['paired_rescan_sha256'],'paired report hash mismatch')
    paired=load(paired_path)
    require(paired['complete'] is True and paired['release_authorized'] is False and
            paired['parent_image_id']==IMAGE and paired['derived_image_id']==iid and
            paired['input_sha256']['derived']==report['archive_sha256'],'paired scan identity mismatch')
    scans={}
    for name in ('parent','derived'):
        path=root/(name+'-rescan.json')
        require(hashfile(path)==paired[name]['scan_sha256'],'raw scan mismatch')
        scans[name]=load(path)
        meta=scans[name]['Metadata']
        expected_image=IMAGE if name=='parent' else iid
        expected_layers=layers if name=='derived' else meta['DiffIDs']
        info=audit.validate_scan(scans[name],expected_image,{'config_id':expected_image,'diff_ids':expected_layers})
        require(all(paired[name][k]==v for k,v in info.items()),'scan summary mismatch')
    delta=compare(scans['parent'],scans['derived'])
    require(all(paired['comparison'][k]==v for k,v in delta.items() if k!='scope'),'paired delta mismatch')
    for name,check in (('hardened.json',hardened),('dataset.json',dataset),('mixed.json',lambda x:mixed(x,65))):
        path=root/name
        require(hashfile(path)==report['regressions'][name],'regression digest mismatch')
        x=load(path)
        require(x['complete'] is True and x['sha']==SHA and x['image_id']==iid,'regression identity mismatch')
        check(x)
    return report,archive,paired,tag

def run(a):
    candidate=a.candidate.resolve(strict=True)
    require(subprocess.check_output(['git','rev-parse','HEAD'],cwd=candidate,text=True).strip()==SHA,'frozen checkout mismatch')
    sys.path[:0]=[str(candidate/'tests'),str(candidate/'tests/acceptance')]
    from audited_soak import bind_report
    a.output.mkdir(mode=0o700)
    report={'candidate_sha':SHA,'experiment_source_sha':a.source_sha,'experiment_run_id':a.run_id,
            'complete':False,'release_authorized':False,
            'scope':'separate experimental physical image 30-minute soak, not production acceptance'}
    tag=None;loaded=False
    try:
        producer,archive,paired,tag=qualify(a.artifact,a.source_sha,a.run_id)
        iid=producer['image_id']
        report.update(image_id=iid,archive_sha256=producer['archive_sha256'],
                      retained_archive_sha256=producer['retained_archive']['sha256'],
                      derived_scan_sha256=paired['derived']['scan_sha256'],
                      producer_report_sha256=hashfile(a.artifact/'prune-experiment.json'),
                      paired_rescan_sha256=producer['paired_rescan_sha256'],
                      security_status=paired['derived']['status'])
        subprocess.run(['docker','load','-i',str(archive)],check=True,timeout=300);loaded=True
        image=json.loads(subprocess.check_output(['docker','image','inspect',iid],text=True,timeout=60))[0]
        require(image['Id']==iid and image['RootFS']['Layers']==producer['diff_ids'] and
                image['Config']['Labels']['org.opencontainers.image.revision']==SHA,'loaded image identity mismatch')
        raw=a.output/'physical-soak.raw.json'
        subprocess.run([sys.executable,str(candidate/'tests/mixed_stress.py'),'--image',iid,'--storage-format','v2',
                        '--seconds','1800','--require-image-revision','--output',str(raw)],
                       cwd=candidate,env={**os.environ,'GITHUB_SHA':SHA},check=True,timeout=2400)
        data=load(raw)
        # Reuse the frozen acceptance validator without publishing this as
        # an official candidate audit run or granting release authorization.
        validated=bind_report(data,{'image_id':iid,'image_archive_sha256':producer['archive_sha256'],
                                   'scan_sha256':paired['derived']['scan_sha256']},SHA,a.run_id,hashfile(raw))
        report.update(raw_sha256=hashfile(raw),operations=validated['operations'],
                      verified_records=validated['verified_records'],complete=True)
    except Exception as exc:
        report['error']=str(exc);raise
    finally:
        error=None
        if loaded:
            try:subprocess.run(['docker','image','rm',tag],check=True,timeout=90)
            except Exception as exc:error=str(exc);report.update(complete=False,cleanup_error=error)
        with (a.output/'physical-soak-experiment.json').open('x') as f:json.dump(report,f,indent=2,allow_nan=False)
        if error:raise RuntimeError(error)

class Tests(unittest.TestCase):
    def test_identity(self):
        source='1'*40
        row={'complete':True,'release_authorized':False,'status':'EXPERIMENT_ONLY',
             'candidate_sha':SHA,'parent_image_id':IMAGE,'experiment_source_sha':source,
             'experiment_run_id':7,'image_id':'sha256:'+'2'*64,
             'physical_layer_verification':{'changed_layers':[{}]}}
        identity(row,source,7)
        for change in ({'complete':False},{'experiment_run_id':8},{'experiment_source_sha':'3'*40},
                       {'image_id':IMAGE},{'release_authorized':True},{'cleanup_errors':[]}):
            with self.assertRaises(ValueError):identity(dict(row,**change),source,7)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','artifact','output'):p.add_argument('--'+name,type=pathlib.Path)
    p.add_argument('--source-sha');p.add_argument('--run-id',type=int)
    p.add_argument('--self-test',action='store_true');a=p.parse_args()
    if a.self_test:unittest.main(argv=[sys.argv[0]])
    else:run(a)

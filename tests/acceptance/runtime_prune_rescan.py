"""Same-database OS scan comparison for the whiteout experiment.
This is scanner evidence, not a VEX determination or release approval.
"""
import datetime,hashlib,json,os,pathlib,subprocess,tempfile,unittest
from live_library_observation import IMAGE,require,digest
from runtime_prune_plan import TARGETS

def file_hash(path):
    with path.open('rb') as f:return digest(f)

def inventory(raw):
    packages={};findings={}
    for row in raw['Results']:
        if row.get('Class')!='os-pkgs':continue
        for p in row['Packages']:
            key=p['ID']
            require(isinstance(key,str) and key.startswith(p['Name']+'@') and key not in packages,'invalid or duplicate package')
            packages[key]=p['Name']
        for v in row.get('Vulnerabilities') or []:
            key=(v['PkgID'],v['VulnerabilityID'])
            require(key not in findings,'duplicate advisory')
            require(v['PkgID']==v['PkgName']+'@'+v['InstalledVersion'],'advisory version mismatch')
            findings[key]={k:v.get(k) for k in ('PkgName','InstalledVersion','Severity','FixedVersion','Status')}
    require(all(packages.get(key[0])==v['PkgName'] for key,v in findings.items()),'advisory package mismatch')
    return packages,findings

def compare(before,after,*,targets=TARGETS):
    old,oldfind=inventory(before);new,newfind=inventory(after)
    removed={key for key,name in old.items() if name in targets}
    require({old[key] for key in removed}==targets,'missing target packages in parent')
    require(new=={key:name for key,name in old.items() if key not in removed},'unexpected package inventory delta')
    expected={key:v for key,v in oldfind.items() if key[0] not in removed}
    require(newfind==expected,'unexpected advisory delta for retained packages')
    return {'removed_package_ids':sorted(removed),'remaining_packages':len(new),
            'removed_findings':[{'package_id':key[0],'advisory':key[1],**v} for key,v in sorted(oldfind.items()) if key[0] in removed],
            'remaining_findings':len(newfind),'new_findings':0,
            'scope':'same-database visible OS package scanner delta only; lower layer bytes remain'}

def rescan(scanner,parent,derived,summary,iid,layers,output,*,physical=False,parent_image=IMAGE,targets=TARGETS):
    import image_audit as audit
    scanner=scanner.resolve(strict=True)
    env={k:v for k,v in os.environ.items() if not k.startswith('TRIVY_')}
    version=subprocess.check_output([str(scanner),'--version'],text=True,timeout=30,env=env)
    require(version.splitlines()[0]=='Version: '+audit.VERSION,'wrong scanner version')
    report={'complete':False,'release_authorized':False,'scanner_version':audit.VERSION,
            'scanner_sha256':file_hash(scanner),'parent_image_id':parent_image,'derived_image_id':iid}
    hashes={name:file_hash(path) for name,path in (('parent',parent),('derived',derived))}
    require(hashes['parent']==summary['retained_archive']['sha256'],'parent compressed archive mismatch')
    report['input_sha256']=hashes
    try:
        with tempfile.TemporaryDirectory(prefix='rc-prune-scan-') as tmp:
            root=pathlib.Path(tmp);cache=root/'cache';ignore=root/'empty-ignore';ignore.touch()
            prefix=[str(scanner),'--cache-dir',str(cache),'image']
            with (output/'rescan.log').open('xb') as log:
                subprocess.run(prefix+['--download-db-only'],env=env,cwd=root,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=300)
                db=cache/'db/trivy.db';meta=cache/'db/metadata.json'
                report['database']=json.loads(meta.read_bytes())
                now=datetime.datetime.now(datetime.timezone.utc)
                report['database_checked_at']=now.isoformat()
                report['database_age_seconds']=audit.validate_db(report['database'],now)
                report['database_sha256']=file_hash(db);report['database_metadata_sha256']=file_hash(meta)
                # The original audit DB need not still be available. Rescan
                # both inputs now, with identical scanner and freshly frozen DB.
                scans={}
                for name,path,image_id,ids in (('parent',parent,parent_image,summary['archive_identity']['diff_ids']),
                                                ('derived',derived,iid,layers)):
                    dest=output/(name+'-rescan.json')
                    require(file_hash(db)==report['database_sha256'] and file_hash(meta)==report['database_metadata_sha256'],'DB changed before scan')
                    subprocess.run(prefix+['--skip-db-update','--skip-java-db-update','--offline-scan','--scanners','vuln',
                        '--pkg-types','os','--list-all-pkgs','--ignorefile',str(ignore),'--format','json','--exit-code','0',
                        '--output',str(dest),'--input',str(path)],env=env,cwd=root,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=600)
                    require(file_hash(db)==report['database_sha256'] and file_hash(meta)==report['database_metadata_sha256'],'DB changed during scan')
                    require(file_hash(path)==hashes[name],'archive changed during scan')
                    raw=json.loads(dest.read_bytes())
                    info=audit.validate_scan(raw,image_id,{'config_id':image_id,'diff_ids':ids})
                    report[name]=dict(info,scan_sha256=file_hash(dest))
                    scans[name]=raw
                report['comparison']=compare(scans['parent'],scans['derived'],targets=targets)
                if physical:report['comparison']['scope']='same-database OS package scanner delta for physically filtered image; not a complete vulnerability assessment'
                report['same_original_audit_database']=report['database_sha256']==summary['database_sha256']
                report['complete']=True
    except Exception as exc:
        report['error']=str(exc);raise
    finally:
        with (output/'paired-rescan.json').open('x') as f:json.dump(report,f,indent=2,allow_nan=False)
    return report

class Tests(unittest.TestCase):
    def test_exact_delta(self):
        def pkg(n):return {'ID':n+'@1','Name':n}
        def vul(n):return {'PkgID':n+'@1','PkgName':n,'InstalledVersion':'1','VulnerabilityID':'CVE-test','Severity':'LOW'}
        def raw(names):return {'Results':[{'Class':'os-pkgs','Packages':[pkg(n) for n in names],'Vulnerabilities':[vul(n) for n in names]}]}
        before=raw(['libc6','libgomp1','libstdc++6'])
        result=compare(before,raw(['libc6']))
        self.assertEqual(result['remaining_findings'],1)
        self.assertEqual(len(result['removed_findings']),2)
        for bad in (raw(['libgomp1','libc6']),raw(['new','libc6']),raw([])):
            with self.assertRaises(ValueError):compare(before,bad)
        changed=raw(['libc6']);changed['Results'][0]['Vulnerabilities']=[]
        with self.assertRaises(ValueError):compare(before,changed)
if __name__=='__main__':unittest.main()

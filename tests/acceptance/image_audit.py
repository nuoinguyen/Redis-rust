"""Audit the runtime OS packages of one freshly built exact-candidate image.
No production image deployment, advisory ignores or automatic approval.
"""
import argparse,datetime,hashlib,json,os,pathlib,re,subprocess,tarfile,tempfile,uuid
VERSION='0.76.2'
SEVERITIES=('UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL')
def require(ok,msg):
    if not ok:raise ValueError(msg)
def command(args,cwd=None,timeout=120,env=None):
    return subprocess.run(args,cwd=cwd,check=True,capture_output=True,text=True,timeout=timeout,env=env).stdout.strip()
def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as src:
        while block:=src.read(1024*1024):h.update(block)
    return h.hexdigest()
def archive_identity(path,image,sha,storage_format='v1'):
    # Docker's runtime ID and the config digest need not be identical
    # across image stores. Bind the actual saved config to the inspected
    # ordered filesystem layers, user and candidate label.
    with tarfile.open(path,'r:*') as tar:
        def member(name):
            item=tar.getmember(name)
            require(item.isfile() and item.size<=16*1024*1024,'invalid archive metadata')
            with tar.extractfile(item) as src:return src.read()
        manifest=json.loads(member('manifest.json'))
        require(isinstance(manifest,list) and len(manifest)==1,'archive must contain one image')
        raw=member(manifest[0]['Config'])
        config=json.loads(raw)
        diff=config['rootfs']['diff_ids']
        require(isinstance(diff,list) and bool(diff) and diff==image['RootFS']['Layers'],'archive layers mismatch')
        require(len(manifest[0]['Layers'])==len(diff),'archive layer count mismatch')
        require(config['config']['Labels']['org.opencontainers.image.revision']==sha,'archive candidate mismatch')
        require(config['config']['User']=='10001','archive user mismatch')
        env=dict(v.split('=',1) for v in config['config'].get('Env',[]) if '=' in v)
        require(env.get('RUSTCACHE_STORAGE_FORMAT','v1')==storage_format,'archive storage format mismatch')
        require(config['os']==image['Os'] and config['architecture']==image['Architecture'],'archive platform mismatch')
    return {'config_id':'sha256:'+hashlib.sha256(raw).hexdigest(),'diff_ids':diff}
def validate_scan(raw,image_id,archive=None):
    require(raw['SchemaVersion']==2,'unsupported scan schema')
    require(raw['ArtifactType']=='container_image','not container image report')
    meta=raw['Metadata']
    scanned=meta['ImageID']
    accepted={image_id} if archive is None else {image_id,archive['config_id']}
    require(scanned in accepted,'scanned image ID mismatch: '+str(scanned))
    if archive is not None:
        require(meta['DiffIDs']==archive['diff_ids'],'scanned image layers mismatch')
        require(meta['ImageConfig']['rootfs']['diff_ids']==archive['diff_ids'],'scanned config layers mismatch')
    require(meta['OS']['Family']=='debian','unexpected or missing runtime OS')
    require(meta['OS'].get('EOSL',False) is False,'end-of-support OS')
    results=raw['Results'];require(isinstance(results,list),'invalid results')
    os_rows=[r for r in results if r.get('Class')=='os-pkgs']
    require(bool(os_rows),'missing OS package scan')
    counts=dict.fromkeys(SEVERITIES,0);packages=0
    for row in os_rows:
        inventory=row['Packages'];require(isinstance(inventory,list) and bool(inventory),'empty OS inventory')
        packages+=len(inventory)
        vulns=row.get('Vulnerabilities') or []
        require(isinstance(vulns,list),'invalid vulnerability list')
        for v in vulns:
            require(isinstance(v.get('VulnerabilityID'),str) and bool(v['VulnerabilityID']),'missing vulnerability identity')
            require(isinstance(v.get('PkgName'),str) and bool(v['PkgName']),'missing vulnerable package')
            require(v['Severity'] in counts,'unknown severity')
            counts[v['Severity']]+=1
    return {'status':'REVIEW_REQUIRED' if sum(counts.values()) else 'PASS',
            'os_packages':packages,'findings_by_severity':counts,'findings':sum(counts.values())}
def validate_db(meta,now):
    updated=datetime.datetime.fromisoformat(meta['UpdatedAt'].replace('Z','+00:00'))
    age=(now-updated).total_seconds()
    require(-300<=age<=72*3600,'advisory DB stale or timestamp in future')
    return age
def original_runtime_base(recipe):
    # Deliberately accept only the two supported literal runtime recipes.
    # Reject multiple Debian stages or an unknown runtime rather than guess.
    matches=[]
    for line in recipe.splitlines():
        fields=line.split()
        if len(fields)>=2 and fields[0]=='FROM' and fields[1].startswith('debian:'):
            require(len(fields)==2,'unexpected candidate runtime stage')
            require(fields[1] in ('debian:bookworm-slim','debian:trixie-slim'),
                    'unsupported candidate runtime base')
            matches.append(fields[1].split(':',1)[1].removesuffix('-slim'))
    require(len(matches)==1,'unexpected candidate runtime recipe')
    return matches[0]
def upgraded_recipe(original,runtime_base='bookworm'):
    base=original_runtime_base(original)
    require(runtime_base in ('bookworm','trixie'),'unsupported runtime base')
    lines=original.splitlines(keepends=True)
    index=next(i for i,line in enumerate(lines) if line.split()==['FROM','debian:'+base+'-slim'])
    lines[index]=f'FROM debian:{runtime_base}-slim\n'+(
        'RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*\n')
    return ''.join(lines)
def recipe_path(candidate,storage_format):
    require(storage_format in ('v1','v2'),'invalid storage format')
    return candidate/'deploy'/('Dockerfile.v2' if storage_format=='v2' else 'Dockerfile')
def run(candidate,sha,scanner,output,runtime_upgrade=False,runtime_base='bookworm',storage_format='v1'):
    candidate=candidate.resolve(strict=True);scanner=scanner.resolve(strict=True);output=output.absolute()
    output.mkdir(mode=0o700)
    report={'candidate_sha':sha,'storage_format':storage_format,'complete':False,'status':'ERROR','scope':'runtime OS package vulnerability scan; RustSec separate'}
    def save():
        tmp=output/'summary.tmp';tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n');tmp.replace(output/'summary.json')
    save()
    tag='rustcache-image-audit:'+uuid.uuid4().hex
    built=False
    try:
        require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
        require(command(['git','rev-parse','HEAD'],candidate)==sha,'wrong candidate')
        require(not command(['git','status','--porcelain','--untracked-files=all'],candidate),'dirty candidate')
        original=recipe_path(candidate,storage_format)
        report['dockerfile_sha256']=digest(original)
        report['lock_sha256']=digest(candidate/'Cargo.lock')
        report['scanner_sha256']=digest(scanner)
        env={k:v for k,v in os.environ.items() if not k.startswith('TRIVY_')}
        with tempfile.TemporaryDirectory(prefix='rc-image-audit-') as tmp:
            root=pathlib.Path(tmp);cache=root/'cache';archive=root/'image.tar'
            ignore=root/'empty-ignore';ignore.touch()
            version=command([str(scanner),'--version'],root,env=env)
            require(version.splitlines()[0]=='Version: '+VERSION,'wrong scanner version')
            report['scanner_version']=VERSION
            recipe=original
            base=original_runtime_base(original.read_text())
            require(runtime_upgrade or runtime_base in ('bookworm',base),'runtime base requires upgrade variant')
            if not runtime_upgrade:runtime_base=base
            report['runtime_variant']=('debian-security-upgrade' if runtime_base=='bookworm' else 'debian-trixie-security-upgrade') if runtime_upgrade else 'original'
            report['runtime_base']=runtime_base
            if runtime_upgrade:
                recipe=root/'Dockerfile'
                recipe.write_text(upgraded_recipe(original.read_text(),runtime_base))
            report['effective_dockerfile_sha256']=digest(recipe)
            (output/'Dockerfile.effective').write_bytes(recipe.read_bytes())
            build=['docker','build','--pull']
            if runtime_upgrade or storage_format=='v2':build.append('--no-cache')
            with (output/'build.log').open('wb') as log:
                subprocess.run(build+['-f',str(recipe),'--label','org.opencontainers.image.revision='+sha,
                                '--label','org.rustcache.runtime.variant='+report['runtime_variant'],
                                '-t',tag,'.'],cwd=candidate,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=1200)
            built=True
            image=json.loads(command(['docker','image','inspect',tag]))[0]
            image_id=image['Id']
            require(re.fullmatch('sha256:[0-9a-f]{64}',image_id) is not None,'invalid image ID')
            require(image['Config']['Labels']['org.opencontainers.image.revision']==sha,'wrong image revision')
            require(image['Config']['User']=='10001','unexpected runtime user')
            report.update(image_id=image_id,os=image['Os'],architecture=image['Architecture'])
            require(image['Config']['Labels']['org.rustcache.runtime.variant']==report['runtime_variant'],'wrong runtime variant')
            if runtime_upgrade or storage_format=='v2':
                # Exercise the same built image before scanning; no production
                # secrets or volumes. Failure blocks the image variant.
                subprocess.run(['python3',str(pathlib.Path(__file__).resolve().with_name('hardened_runtime.py')),
                                '--image',tag,'--storage-format',storage_format,'--output',str(output/'hardened-runtime-results.json')],
                               env={**os.environ,'GITHUB_SHA':sha},check=True,timeout=300)
                runtime=json.loads((output/'hardened-runtime-results.json').read_bytes())
                require(runtime['complete'] is True and runtime['image_id']==image_id and runtime['storage_format']==storage_format,'runtime regression identity mismatch')
                if storage_format=='v2':require(runtime['sha']==sha,'runtime candidate mismatch')
                report['runtime_regression_sha256']=digest(output/'hardened-runtime-results.json')
            subprocess.run(['docker','save','-o',str(archive),image_id],check=True,timeout=120)
            report['image_archive_sha256']=digest(archive)
            report['archive_identity']=archive_identity(archive,image,sha,storage_format)
            prefix=[str(scanner),'--cache-dir',str(cache),'image']
            with (output/'scan.stderr.log').open('wb') as err:
                subprocess.run(prefix+['--download-db-only'],cwd=root,env=env,stdout=err,stderr=subprocess.STDOUT,check=True,timeout=300)
                metadata=cache/'db/metadata.json';db=cache/'db/trivy.db'
                report['database']=json.loads(metadata.read_bytes())
                scanned_at=datetime.datetime.now(datetime.timezone.utc)
                report['database_checked_at']=scanned_at.isoformat()
                report['database_age_seconds']=validate_db(report['database'],scanned_at)
                report['database_sha256']=digest(db)
                save()
                subprocess.run(prefix+['--skip-db-update','--skip-java-db-update','--offline-scan','--scanners','vuln',
                    '--pkg-types','os','--list-all-pkgs','--ignorefile',str(ignore),'--format','json','--exit-code','0',
                    '--output',str(output/'scan.json'),'--input',str(archive)],cwd=root,env=env,
                    stdout=err,stderr=subprocess.STDOUT,check=True,timeout=600)
            require(digest(db)==report['database_sha256'],'database changed during scan')
            require(digest(archive)==report['image_archive_sha256'],'image archive changed')
            require(digest(candidate/'Cargo.lock')==report['lock_sha256'],'lock changed')
            report['scan_sha256']=digest(output/'scan.json')
            raw=json.loads((output/'scan.json').read_bytes())
            report['scanned_image_id']=raw.get('Metadata',{}).get('ImageID')
            report.update(validate_scan(raw,image_id,report['archive_identity']))
            report['fix_available_findings']=[{k:v.get(k) for k in ('VulnerabilityID','PkgName','InstalledVersion','FixedVersion','Severity')}
                for row in raw['Results'] if row.get('Class')=='os-pkgs' for v in (row.get('Vulnerabilities') or []) if v.get('FixedVersion')]
            report['high_critical_findings']=[{k:v.get(k) for k in ('VulnerabilityID','PkgName','InstalledVersion','FixedVersion','Severity','Status')}
                for row in raw['Results'] if row.get('Class')=='os-pkgs' for v in (row.get('Vulnerabilities') or []) if v['Severity'] in ('HIGH','CRITICAL')]
            report['complete']=True
    except Exception as exc:
        report.update(status='ERROR',complete=False,error=str(exc))
    finally:
        if built:
            try:command(['docker','image','rm',tag])
            except Exception as exc:report.update(status='ERROR',complete=False,cleanup_error=str(exc))
        save();print(json.dumps(report,indent=2))
    return 0 if report['complete'] and report['status']=='PASS' else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('candidate','scanner','output'):p.add_argument('--'+arg,required=True,type=pathlib.Path)
    p.add_argument('--sha',required=True)
    p.add_argument('--storage-format',choices=('v1','v2'),default='v1')
    p.add_argument('--runtime-upgrade',action='store_true',help='test patched runtime recipe, not original candidate image')
    p.add_argument('--runtime-base',choices=('bookworm','trixie'),default='bookworm')
    a=p.parse_args();raise SystemExit(run(a.candidate,a.sha,a.scanner,a.output,a.runtime_upgrade,a.runtime_base,a.storage_format))
,recipe,re.MULTILINE)
    require(len(matches)==1,'unexpected candidate runtime recipe')
    return matches[0]
def upgraded_recipe(original,runtime_base='bookworm'):
    anchor='FROM debian:'+original_runtime_base(original)+'-slim\n'
    require(original.count(anchor)==1,'unexpected candidate runtime recipe')
    require(runtime_base in ('bookworm','trixie'),'unsupported runtime base')
    replacement=f'FROM debian:{runtime_base}-slim\n'
    return original.replace(anchor,replacement+
        'RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*\n',1)
def recipe_path(candidate,storage_format):
    require(storage_format in ('v1','v2'),'invalid storage format')
    return candidate/'deploy'/('Dockerfile.v2' if storage_format=='v2' else 'Dockerfile')
def run(candidate,sha,scanner,output,runtime_upgrade=False,runtime_base='bookworm',storage_format='v1'):
    candidate=candidate.resolve(strict=True);scanner=scanner.resolve(strict=True);output=output.absolute()
    output.mkdir(mode=0o700)
    report={'candidate_sha':sha,'storage_format':storage_format,'complete':False,'status':'ERROR','scope':'runtime OS package vulnerability scan; RustSec separate'}
    def save():
        tmp=output/'summary.tmp';tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n');tmp.replace(output/'summary.json')
    save()
    tag='rustcache-image-audit:'+uuid.uuid4().hex
    built=False
    try:
        require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
        require(command(['git','rev-parse','HEAD'],candidate)==sha,'wrong candidate')
        require(not command(['git','status','--porcelain','--untracked-files=all'],candidate),'dirty candidate')
        original=recipe_path(candidate,storage_format)
        report['dockerfile_sha256']=digest(original)
        report['lock_sha256']=digest(candidate/'Cargo.lock')
        report['scanner_sha256']=digest(scanner)
        env={k:v for k,v in os.environ.items() if not k.startswith('TRIVY_')}
        with tempfile.TemporaryDirectory(prefix='rc-image-audit-') as tmp:
            root=pathlib.Path(tmp);cache=root/'cache';archive=root/'image.tar'
            ignore=root/'empty-ignore';ignore.touch()
            version=command([str(scanner),'--version'],root,env=env)
            require(version.splitlines()[0]=='Version: '+VERSION,'wrong scanner version')
            report['scanner_version']=VERSION
            recipe=original
            require(runtime_upgrade or runtime_base=='bookworm','runtime base requires upgrade variant')
            report['runtime_variant']=('debian-security-upgrade' if runtime_base=='bookworm' else 'debian-trixie-security-upgrade') if runtime_upgrade else 'original'
            report['runtime_base']=runtime_base
            if runtime_upgrade:
                recipe=root/'Dockerfile'
                recipe.write_text(upgraded_recipe(original.read_text(),runtime_base))
            report['effective_dockerfile_sha256']=digest(recipe)
            (output/'Dockerfile.effective').write_bytes(recipe.read_bytes())
            build=['docker','build','--pull']
            if runtime_upgrade:build.append('--no-cache')
            with (output/'build.log').open('wb') as log:
                subprocess.run(build+['-f',str(recipe),'--label','org.opencontainers.image.revision='+sha,
                                '--label','org.rustcache.runtime.variant='+report['runtime_variant'],
                                '-t',tag,'.'],cwd=candidate,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=1200)
            built=True
            image=json.loads(command(['docker','image','inspect',tag]))[0]
            image_id=image['Id']
            require(re.fullmatch('sha256:[0-9a-f]{64}',image_id) is not None,'invalid image ID')
            require(image['Config']['Labels']['org.opencontainers.image.revision']==sha,'wrong image revision')
            require(image['Config']['User']=='10001','unexpected runtime user')
            report.update(image_id=image_id,os=image['Os'],architecture=image['Architecture'])
            require(image['Config']['Labels']['org.rustcache.runtime.variant']==report['runtime_variant'],'wrong runtime variant')
            if runtime_upgrade or storage_format=='v2':
                # Exercise the same built image before scanning; no production
                # secrets or volumes. Failure blocks the image variant.
                subprocess.run(['python3',str(pathlib.Path(__file__).resolve().with_name('hardened_runtime.py')),
                                '--image',tag,'--storage-format',storage_format,'--output',str(output/'hardened-runtime-results.json')],
                               env={**os.environ,'GITHUB_SHA':sha},check=True,timeout=300)
                runtime=json.loads((output/'hardened-runtime-results.json').read_bytes())
                require(runtime['complete'] is True and runtime['image_id']==image_id and runtime['storage_format']==storage_format,'runtime regression identity mismatch')
                if storage_format=='v2':require(runtime['sha']==sha,'runtime candidate mismatch')
                report['runtime_regression_sha256']=digest(output/'hardened-runtime-results.json')
            subprocess.run(['docker','save','-o',str(archive),image_id],check=True,timeout=120)
            report['image_archive_sha256']=digest(archive)
            report['archive_identity']=archive_identity(archive,image,sha,storage_format)
            prefix=[str(scanner),'--cache-dir',str(cache),'image']
            with (output/'scan.stderr.log').open('wb') as err:
                subprocess.run(prefix+['--download-db-only'],cwd=root,env=env,stdout=err,stderr=subprocess.STDOUT,check=True,timeout=300)
                metadata=cache/'db/metadata.json';db=cache/'db/trivy.db'
                report['database']=json.loads(metadata.read_bytes())
                scanned_at=datetime.datetime.now(datetime.timezone.utc)
                report['database_checked_at']=scanned_at.isoformat()
                report['database_age_seconds']=validate_db(report['database'],scanned_at)
                report['database_sha256']=digest(db)
                save()
                subprocess.run(prefix+['--skip-db-update','--skip-java-db-update','--offline-scan','--scanners','vuln',
                    '--pkg-types','os','--list-all-pkgs','--ignorefile',str(ignore),'--format','json','--exit-code','0',
                    '--output',str(output/'scan.json'),'--input',str(archive)],cwd=root,env=env,
                    stdout=err,stderr=subprocess.STDOUT,check=True,timeout=600)
            require(digest(db)==report['database_sha256'],'database changed during scan')
            require(digest(archive)==report['image_archive_sha256'],'image archive changed')
            require(digest(candidate/'Cargo.lock')==report['lock_sha256'],'lock changed')
            report['scan_sha256']=digest(output/'scan.json')
            raw=json.loads((output/'scan.json').read_bytes())
            report['scanned_image_id']=raw.get('Metadata',{}).get('ImageID')
            report.update(validate_scan(raw,image_id,report['archive_identity']))
            report['fix_available_findings']=[{k:v.get(k) for k in ('VulnerabilityID','PkgName','InstalledVersion','FixedVersion','Severity')}
                for row in raw['Results'] if row.get('Class')=='os-pkgs' for v in (row.get('Vulnerabilities') or []) if v.get('FixedVersion')]
            report['high_critical_findings']=[{k:v.get(k) for k in ('VulnerabilityID','PkgName','InstalledVersion','FixedVersion','Severity','Status')}
                for row in raw['Results'] if row.get('Class')=='os-pkgs' for v in (row.get('Vulnerabilities') or []) if v['Severity'] in ('HIGH','CRITICAL')]
            report['complete']=True
    except Exception as exc:
        report.update(status='ERROR',complete=False,error=str(exc))
    finally:
        if built:
            try:command(['docker','image','rm',tag])
            except Exception as exc:report.update(status='ERROR',complete=False,cleanup_error=str(exc))
        save();print(json.dumps(report,indent=2))
    return 0 if report['complete'] and report['status']=='PASS' else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('candidate','scanner','output'):p.add_argument('--'+arg,required=True,type=pathlib.Path)
    p.add_argument('--sha',required=True)
    p.add_argument('--storage-format',choices=('v1','v2'),default='v1')
    p.add_argument('--runtime-upgrade',action='store_true',help='test patched runtime recipe, not original candidate image')
    p.add_argument('--runtime-base',choices=('bookworm','trixie'),default='bookworm')
    a=p.parse_args();raise SystemExit(run(a.candidate,a.sha,a.scanner,a.output,a.runtime_upgrade,a.runtime_base,a.storage_format))

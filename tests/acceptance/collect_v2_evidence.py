"""Collect trusted exact-SHA CI evidence without granting release authority."""
import argparse,hashlib,json,os,pathlib,subprocess,re,tempfile
from v2_release_gate import consolidate,require,equal
from image_audit import command
from audited_soak import bind_report
from v2_closure_checklist import evaluate
DEVELOPMENT=('v2-runtime-evidence','v2-hardened-runtime-evidence',
             'v2-dataset-stress-evidence','v2-ambiguous-ack-evidence','v2-mixed-stress-evidence')
STEPS=('V2 offline backup and restore','V2 isolated filesystem ENOSPC recovery',
       'Validate exact-SHA V2 scaled evidence')
def strict_json(raw):
    # Never normalize conflicting duplicate keys into apparently valid
    # evidence. Reject non-standard numeric constants before comparison.
    def unique(pairs):
        result={}
        for key,value in pairs:
            require(key not in result,'duplicate evidence field: '+key)
            result[key]=value
        return result
    def invalid_constant(value):
        raise ValueError('invalid evidence constant: '+value)
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid_constant)
def api(repo,suffix):
    return strict_json(command(['gh','api',f'repos/{repo}/actions/{suffix}']))
def run_identity(run,repo,sha,path):
    equal(run['head_sha'],sha,'run SHA')
    equal(run['head_repository']['full_name'],repo,'source repository')
    equal(run['path'],path,'workflow path')
def select_ci(runs,repo,sha):
    matches=[]
    for r in runs:
        if r.get('head_sha')!=sha or r.get('event')!='push':continue
        run_identity(r,repo,sha,'.github/workflows/ci.yml')
        matches.append(r)
    return max(matches,key=lambda r:r['id'],default=None)
def first_attempt(run):
    # Named artifacts can survive a rerun. Until artifact-to-attempt binding
    # is available, never mix files and step evidence across attempts.
    return type(run.get('run_attempt')) is int and run['run_attempt']==1

def backup_steps(jobs):
    test=[j for j in jobs if j['name']=='test']
    require(len(test)==1,'missing or duplicate functional job')
    steps=test[0]['steps']
    for name in STEPS:
        matches=[s for s in steps if s['name']==name]
        require(len(matches)==1 and matches[0]['conclusion']=='success','missing successful step: '+name)
def completed_job_steps(jobs,name,required_steps,conclusions=('success',)):
    rows=[j for j in jobs if j['name']==name]
    require(len(rows)==1,'missing or duplicate job: '+name)
    job=rows[0]
    equal(job['status'],'completed',name+' status')
    require(job['conclusion'] in conclusions,'unexpected job conclusion: '+name)
    for step in required_steps:
        matches=[s for s in job['steps'] if s['name']==step]
        require(len(matches)==1 and matches[0]['status']=='completed' and matches[0]['conclusion']=='success','missing successful step: '+step)

def verify_runtime_inventory(image,dest,sha,jobs):
    from runtime_experiment import generate
    # The image job can intentionally conclude failure for REVIEW_REQUIRED.
    # Inventory still needs a successful named step in that completed job.
    completed_job_steps(jobs,'image',('Qualify retained archive for isolated soak',
                        'Distroless experiment image inventory'),('success','failure'))
    observed=strict_json((dest/'runtime-experiment.json').read_bytes())
    actual_sbom=(dest/'runtime-sbom.cdx.json').read_bytes()
    expected,expected_sbom=generate(image,sha)
    equal(json.dumps(observed,sort_keys=True,allow_nan=False),
          json.dumps(expected,sort_keys=True,allow_nan=False),'reconstructed runtime inventory')
    equal(actual_sbom,expected_sbom,'reconstructed SBOM bytes')
    inventory=expected['runtime_inventory']
    require(inventory['known_shell_paths_absent'] is True,'known shell path present')
    build=inventory['cargo_build_inventory']
    equal(build['status'],'BUILD_OBSERVED','Cargo build observation')
    return {'status':'PASS','sbom_sha256':hashlib.sha256(actual_sbom).hexdigest(),
            'image_id':expected['experiment']['image_id'],
            'observed_cargo_packages':build['unique_packages'],
            'scope':'inventory reproducibility only; incomplete SBOM, not security approval'}

def verify_advisory_register(image,dest,sha,jobs):
    from runtime_candidate_security_register import register
    from v2_release_gate import image_security
    # A completed scan may legitimately report REVIEW_REQUIRED. The
    # advisory register must nevertheless cover the exact scan, without
    # altered dispositions, missing rows or implied human approval.
    completed_job_steps(jobs,'image',('Build exact-candidate advisory review register',),('success','failure'))
    raw=(dest/'v2-advisory-register.json').read_bytes()
    observed=strict_json(raw)
    summary=image_security(image,sha)
    expected=register((image/'scan.json').read_bytes(),summary,sha)
    equal(json.dumps(observed,sort_keys=True,allow_nan=False),
          json.dumps(expected,sort_keys=True,allow_nan=False),'reconstructed advisory register')
    return {'status':'PASS','register_sha256':hashlib.sha256(raw).hexdigest(),
            'image_id':expected['image_id'],'scan_sha256':expected['scan_sha256'],
            'findings_count':expected['findings_count'],'security_approval':'PENDING',
            'scope':'advisory inventory provenance only; not security approval'}

def successful_job(jobs,name,required_steps):
    rows=[j for j in jobs if j['name']==name]
    require(len(rows)==1,'missing or duplicate job: '+name)
    job=rows[0]
    equal(job['status'],'completed',name+' status')
    equal(job['conclusion'],'success',name+' conclusion')
    for step in required_steps:
        matches=[s for s in job['steps'] if s['name']==step]
        require(len(matches)==1 and matches[0]['conclusion']=='success','missing successful step: '+step)
def audit_job_observation(jobs,name,step,content_status):
    """A completed scanner reporting findings is not a scanner execution error.

    The original independently validated content remains REVIEW_REQUIRED.
    This helper establishes only consistency of the named step and job.
    """
    require(content_status in ('PASS','REVIEW_REQUIRED'),'audit content not validated: '+name)
    expected='success' if content_status=='PASS' else 'failure'
    rows=[j for j in jobs if j['name']==name]
    require(len(rows)==1,'missing or duplicate audit job: '+name)
    job=rows[0]
    equal(job['status'],'completed',name+' status')
    equal(job['conclusion'],expected,name+' conclusion')
    steps=[s for s in job['steps'] if s['name']==step]
    require(len(steps)==1,'missing or duplicate audit step: '+step)
    equal(steps[0]['status'],'completed',step+' status')
    equal(steps[0]['conclusion'],expected,step+' conclusion')
    return {'status':'PASS','audit_content_status':content_status,
            'job_conclusion':expected,'step_conclusion':expected}

def verify_soak_lineage(bound_path,raw_path,summary,sha,run,jobs):
    successful_job(jobs,'audited-soak',('Run isolated soak on retained scanned image',))
    raw=raw_path.read_bytes()
    bound=strict_json(bound_path.read_bytes())
    expected=bind_report(strict_json(raw),summary,sha,run,hashlib.sha256(raw).hexdigest())
    # Canonical JSON comparison also distinguishes bool from int and rejects
    # non-finite values. No bound field may silently replace a raw field.
    equal(json.dumps(bound,sort_keys=True,allow_nan=False),
          json.dumps(expected,sort_keys=True,allow_nan=False),'raw/bound soak evidence')
def download(repo,run,name,destination,issues):
    # Do not expose a partially extracted or failed download to the gate.
    # Stage each named artifact separately, then publish its regular files.
    destination.mkdir(parents=True,exist_ok=True)
    published=[]
    try:
        with tempfile.TemporaryDirectory(prefix='.artifact-',dir=destination.parent) as tmp:
            stage=pathlib.Path(tmp)
            command(['gh','run','download',str(run),'--repo',repo,'--name',name,'--dir',str(stage)],timeout=180)
            entries=[p for p in stage.rglob('*') if not p.is_dir() or p.is_symlink()]
            require(bool(entries),'empty artifact')
            for src in entries:
                require(src.is_file() and not src.is_symlink(),'unexpected artifact entry')
                target=destination/src.relative_to(stage)
                require(not target.exists() and not target.is_symlink(),'duplicate artifact file')
            for src in entries:
                target=destination/src.relative_to(stage)
                target.parent.mkdir(parents=True,exist_ok=True)
                os.link(src,target)
                published.append(target)
    except (OSError,ValueError,subprocess.SubprocessError) as e:
        for target in published:target.unlink()
        issues.append({'artifact':name,'run_id':run,'error':str(e)})
def run(repo,sha,security_run,output):
    require(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo) is not None,'repository')
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None and security_run>0,'candidate identity')
    equal(command(['git','rev-parse','HEAD']),sha,'checkout SHA')
    equal(command(['git','status','--porcelain','--untracked-files=all']),'','clean candidate checkout')
    lock_hash=hashlib.sha256(pathlib.Path('Cargo.lock').read_bytes()).hexdigest()
    recipe_hash=hashlib.sha256(pathlib.Path('deploy/Dockerfile.v2').read_bytes()).hexdigest()
    output.mkdir(mode=0o700)
    issues=[];sources={'security_run_id':security_run,'functional_run_id':None}
    development=output/'development';dependency=output/'dependency';image=output/'image';soak=output/'soak'
    sec=api(repo,f'runs/{security_run}')
    run_identity(sec,repo,sha,'.github/workflows/v2-security.yml')
    equal(sec['id'],security_run,'security run ID')
    require(sec['event'] in ('push','workflow_dispatch'),'unsupported security event')
    require(first_attempt(sec),'security rerun artifact lineage not supported; dispatch a fresh run')
    sources['security_run_attempt']=sec['run_attempt']
    # Security workflow is still running because this collector is its last job.
    for name,dest in [('v2-rustsec-evidence',dependency),('v2-image-audit-evidence',image),('v2-soak-evidence',soak)]:
        download(repo,security_run,name,dest,issues)
    ci=select_ci(api(repo,f'workflows/ci.yml/runs?head_sha={sha}&event=push&per_page=100')['workflow_runs'],repo,sha)
    provenance='NOT_RUN';backup='NOT_RUN';crash='NOT_RUN';functional_jobs=None
    if ci is not None:
        sources['functional_run_id']=ci['id']
        sources['functional_run_attempt']=ci.get('run_attempt')
        if not first_attempt(ci):provenance='BLOCKED_ATTEMPT'
        elif ci['status']!='completed':provenance='PENDING'
        elif ci['conclusion']!='success':provenance='FAIL'
        else:
            provenance='PASS'
            for name in DEVELOPMENT:download(repo,ci['id'],name,development,issues)
            try:
                functional_jobs=api(repo,f'runs/{ci["id"]}/attempts/1/jobs?per_page=100')['jobs']
                backup_steps(functional_jobs)
                successful_job(functional_jobs,'test',STEPS)
                backup='PASS'
            except (ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
                backup='FAIL';issues.append({'run_id':ci['id'],'error':str(e)})
            try:
                require(functional_jobs is not None,'functional job metadata unavailable')
                successful_job(functional_jobs,'test',('Controlled V2 transaction crash boundary evidence',))
                crash='PASS'
            except (ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
                crash='FAIL';issues.append({'run_id':ci['id'],'error':str(e)})
    # Validate source run binding separately from image content.
    soak_path=soak/'v2-soak-results.json'
    report=consolidate(sha,development,soak=soak_path,dependency=dependency,image=image)
    # A single attempt-specific snapshot is shared by all security checks.
    # If it cannot be obtained, preserve partial artifacts, never provenance.
    try:
        security_attempt_jobs=api(repo,f'runs/{security_run}/attempts/1/jobs?per_page=100')['jobs']
        require(type(security_attempt_jobs) is list,'invalid security jobs response')
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        security_attempt_jobs=[]
        issues.append({'run_id':security_run,'error':str(e)})
    lineage={'status':'NOT_RUN'}
    if soak_path.is_file():
        try:
            raw_path=soak/'v2-soak-results.raw.json'
            summary=strict_json((image/'summary.json').read_bytes())
            verify_soak_lineage(soak_path,raw_path,summary,sha,security_run,security_attempt_jobs)
            lineage={'status':'PASS','raw_sha256':hashlib.sha256(raw_path.read_bytes()).hexdigest()}
        except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as e:
            lineage={'status':'FAIL','error':str(e)}
    report['gates']['soak_raw_provenance']=lineage
    if lineage['status']!='PASS':
        report['technical_content_complete']=False
    # Signature evidence is independent of scan/soak. Do not infer builder
    # authenticity or final-image signing from a runtime-base check.
    signature={'status':'NOT_RUN'}
    from image_audit import pinned_nondebug_inputs
    from verify_runtime_signature import validate_claims,ISSUER,IDENTITY
    dest=output/'signature'
    download(repo,security_run,'v2-runtime-signature',dest,issues)
    try:
        successful_job(security_attempt_jobs,'runtime-signature',('Verify exact Distroless upstream signature',))
        sig=strict_json((dest/'runtime-signature.json').read_bytes())
        raw=(dest/'verified-signatures.json').read_bytes()
        recipe=(image/'Dockerfile.effective').read_text()
        reference=pinned_nondebug_inputs(recipe)['runtime']
        reference=reference.split(':nonroot@',1)[0]+'@'+reference.rsplit('@',1)[1]
        equal(sig['status'],'PASS','runtime signature status')
        equal(sig['runtime_reference'],reference,'runtime signature reference')
        equal(sig['identity'],IDENTITY,'signature identity')
        equal(sig['issuer'],ISSUER,'signature issuer')
        equal(sig['signature_output_sha256'],hashlib.sha256(raw).hexdigest(),'signature artifact digest')
        equal(sig['verified_signatures'],validate_claims(strict_json(raw),reference),'signature count')
        signature={'status':'PASS','reference':reference,'scope':'upstream runtime only; trusted CI verification'}
    except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as e:
        signature={'status':'FAIL','error':str(e)}
    report['gates']['runtime_base_signature']=signature
    if signature['status']!='PASS':report['technical_content_complete']=False
    dest=output/'runtime-inventory'
    download(repo,security_run,'v2-runtime-experiment',dest,issues)
    try:
        inventory=verify_runtime_inventory(image,dest,sha,security_attempt_jobs)
    except (OSError,ValueError,KeyError,TypeError,IndexError,AttributeError,StopIteration,OverflowError,subprocess.SubprocessError) as e:
        inventory={'status':'FAIL','error':str(e)}
    report['gates']['runtime_inventory_provenance']=inventory
    if inventory['status']!='PASS':report['technical_content_complete']=False
    dest=output/'advisory-register'
    download(repo,security_run,'v2-advisory-review-register',dest,issues)
    try:
        advisory=verify_advisory_register(image,dest,sha,security_attempt_jobs)
    except (OSError,ValueError,KeyError,TypeError,IndexError,AttributeError,StopIteration,OverflowError,subprocess.SubprocessError) as e:
        advisory={'status':'FAIL','error':str(e)}
    report['gates']['advisory_register_provenance']=advisory
    # Independently bind both reports to actual checked-out runtime inputs.
    inputs={'status':'NOT_RUN'};security_jobs={'status':'NOT_RUN'}
    try:
        dep=strict_json((dependency/'summary.json').read_bytes())
        img=strict_json((image/'summary.json').read_bytes())
        equal(dep['lock_sha256'],lock_hash,'candidate RustSec lockfile')
        equal(img['lock_sha256'],lock_hash,'candidate image lockfile')
        equal(img['dockerfile_sha256'],recipe_hash,'candidate image recipe')
        inputs={'status':'PASS','lock_sha256':lock_hash,'dockerfile_sha256':recipe_hash}
    except (OSError,ValueError,KeyError,TypeError) as e:inputs={'status':'FAIL','error':str(e)}
    try:
        observations={}
        for name,step,gate in (
            ('rustsec','Audit exact candidate lockfile','rustsec_content'),
            ('image','Build, harden and scan actual V2 candidate','image_scan_content')):
            observations[name]=audit_job_observation(security_attempt_jobs,name,step,
                report['gates'][gate]['status'])
        security_jobs={'status':'PASS','observations':observations,
                       'scope':'audit execution provenance only; not security approval'}
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        security_jobs={'status':'FAIL','error':str(e)}
    # Detect an attempt change during named-artifact download. A caller
    # must not assemble attempt-one jobs with later-attempt artifacts.
    try:
        latest=api(repo,f'runs/{security_run}')
        run_identity(latest,repo,sha,'.github/workflows/v2-security.yml')
        equal(latest['id'],security_run,'security run ID')
        require(first_attempt(latest),'security run attempt changed during collection')
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        security_jobs={'status':'FAIL','error':str(e)}
        issues.append({'run_id':security_run,'error':str(e)})
    if provenance=='PASS':
        try:
            latest=api(repo,f'runs/{ci["id"]}')
            run_identity(latest,repo,sha,'.github/workflows/ci.yml')
            equal(latest['id'],ci['id'],'functional run ID')
            require(first_attempt(latest),'functional run attempt changed during collection')
            equal(latest['status'],'completed','functional run status')
            equal(latest['conclusion'],'success','functional run conclusion')
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            provenance='FAIL';backup='BLOCKED';crash='BLOCKED'
            issues.append({'run_id':ci['id'],'error':str(e)})
    report['gates']['candidate_input_identity']=inputs
    report['gates']['security_job_provenance']=security_jobs
    report['technical_content_complete']=all(g['status']=='PASS' for g in report['gates'].values())
    report['sources']=sources
    report['collection_errors']=issues
    report['external_gates']['ci_provenance']=provenance
    report['external_gates']['backup_enospc_ci_steps']=backup
    report['external_gates']['controlled_v2_crash_ci_steps']=crash
    # Never promote a content check or an incomplete collection to release approval.
    report['release_authorized']=False
    report['closure_checklist']=evaluate(report)
    with (output/'unified-acceptance.json').open('x') as out:
        json.dump(report,out,indent=2,allow_nan=False);out.write('\n')
    print(json.dumps(report,indent=2))
    # This is an evidence collector, not the production release gate.
    # Partial/blocked results are useful artifacts, not a passing release.
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',required=True)
    p.add_argument('--sha',required=True)
    p.add_argument('--security-run',required=True,type=int)
    p.add_argument('--output',required=True,type=pathlib.Path)
    a=p.parse_args();run(a.repo,a.sha,a.security_run,a.output)

"""Collect trusted exact-SHA CI evidence without granting release authority."""
import argparse,json,pathlib,subprocess,re
from v2_release_gate import consolidate,require,equal
from image_audit import command
DEVELOPMENT=('v2-runtime-evidence','v2-hardened-runtime-evidence',
             'v2-dataset-stress-evidence','v2-ambiguous-ack-evidence','v2-mixed-stress-evidence')
STEPS=('V2 offline backup and restore','V2 isolated filesystem ENOSPC recovery',
       'Validate exact-SHA V2 scaled evidence')
def api(repo,suffix):
    return json.loads(command(['gh','api',f'repos/{repo}/actions/{suffix}']))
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
def backup_steps(jobs):
    test=[j for j in jobs if j['name']=='test']
    require(len(test)==1,'missing or duplicate functional job')
    steps=test[0]['steps']
    for name in STEPS:
        matches=[s for s in steps if s['name']==name]
        require(len(matches)==1 and matches[0]['conclusion']=='success','missing successful step: '+name)
def download(repo,run,name,destination,issues):
    destination.mkdir(parents=True,exist_ok=True)
    try:
        command(['gh','run','download',str(run),'--repo',repo,'--name',name,'--dir',str(destination)],timeout=180)
    except (OSError,subprocess.SubprocessError) as e:
        issues.append({'artifact':name,'run_id':run,'error':str(e)})
def run(repo,sha,security_run,output):
    require(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo) is not None,'repository')
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None and security_run>0,'candidate identity')
    equal(command(['git','rev-parse','HEAD']),sha,'checkout SHA')
    output.mkdir(mode=0o700)
    issues=[];sources={'security_run_id':security_run,'functional_run_id':None}
    development=output/'development';dependency=output/'dependency';image=output/'image';soak=output/'soak'
    sec=api(repo,f'runs/{security_run}')
    run_identity(sec,repo,sha,'.github/workflows/v2-security.yml')
    # Security workflow is still running because this collector is its last job.
    for name,dest in [('v2-rustsec-evidence',dependency),('v2-image-audit-evidence',image),('v2-soak-evidence',soak)]:
        download(repo,security_run,name,dest,issues)
    ci=select_ci(api(repo,f'workflows/ci.yml/runs?head_sha={sha}&event=push&per_page=100')['workflow_runs'],repo,sha)
    provenance='NOT_RUN';backup='NOT_RUN'
    if ci is not None:
        sources['functional_run_id']=ci['id']
        if ci['status']!='completed':provenance='PENDING'
        elif ci['conclusion']!='success':provenance='FAIL'
        else:
            provenance='PASS'
            for name in DEVELOPMENT:download(repo,ci['id'],name,development,issues)
            try:
                backup_steps(api(repo,f'runs/{ci["id"]}/jobs?per_page=100')['jobs'])
                backup='PASS'
            except (ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
                backup='FAIL';issues.append({'run_id':ci['id'],'error':str(e)})
    # Validate source run binding separately from image content.
    soak_path=soak/'v2-soak-results.json'
    report=consolidate(sha,development,soak=soak_path,dependency=dependency,image=image)
    if soak_path.is_file():
        try:
            equal(json.loads(soak_path.read_bytes())['audit_run_id'],security_run,'soak source audit run')
        except (OSError,ValueError,KeyError,TypeError) as e:
            report['gates']['audited_soak_identity']={'status':'FAIL','error':str(e)}
            report['technical_content_complete']=False
    report['sources']=sources
    report['collection_errors']=issues
    report['external_gates']['ci_provenance']=provenance
    report['external_gates']['backup_enospc_ci_steps']=backup
    # Never promote a content check or an incomplete collection to release approval.
    report['release_authorized']=False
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

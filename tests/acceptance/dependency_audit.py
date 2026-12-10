"""Run a fresh RustSec audit of the exact candidate Cargo.lock.

An audit is scoped to RustSec findings, not a vulnerability-free assertion.
No automatic updates, advisory suppressions, release approval or deployment.
"""
import argparse,hashlib,json,os,pathlib,re,subprocess,tempfile,time,tomllib
VERSION='0.23.0'
DB='https://github.com/RustSec/advisory-db.git'
def require(ok,msg):
    if not ok:raise ValueError(msg)
def command(args,cwd=None,timeout=120):
    return subprocess.run(args,cwd=cwd,check=True,capture_output=True,text=True,timeout=timeout).stdout.strip()
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def validate_version(value):
    # cargo-audit 0.23.0 reports its clap subcommand name as
    # cargo-audit-audit when invoked via cargo audit --version.
    require(value in ('cargo-audit '+VERSION,'cargo-audit-audit '+VERSION),'unexpected scanner version')
def validate(raw,code):
    require(type(code) is int and code in (0,1),'scanner execution failed')
    v=raw['vulnerabilities'];count=v['count']
    require(type(count) is int and count>=0 and type(v['found']) is bool,'invalid vulnerability summary')
    require(isinstance(v['list'],list) and len(v['list'])==count and v['found']==(count>0),'inconsistent vulnerability summary')
    warnings=raw['warnings'];require(isinstance(warnings,dict),'invalid warning summary')
    require(all(isinstance(rows,list) for rows in warnings.values()),'invalid warning list')
    warning_count=sum(len(rows) for rows in warnings.values())
    # Even informational warnings are held for review. Never suppress.
    require(code!=0 or count==0,'scanner exit contradicts findings')
    if count or warning_count:return {'status':'REVIEW_REQUIRED','vulnerabilities':count,'warnings':warning_count}
    require(code==0,'nonzero exit without reported findings')
    return {'status':'PASS','vulnerabilities':0,'warnings':0}
def run(candidate,sha,output):
    candidate=candidate.resolve(strict=True);output=output.absolute()
    output.mkdir(mode=0o700)
    report={'candidate_sha':sha,'complete':False,'status':'ERROR','scope':'RustSec lockfile advisory scan only'}
    def save():
        tmp=output/'summary.tmp';tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n');tmp.replace(output/'summary.json')
    save()
    try:
        require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
        require(command(['git','rev-parse','HEAD'],candidate)==sha,'candidate SHA mismatch')
        require(not command(['git','status','--porcelain','--untracked-files=all'],candidate),'dirty candidate checkout')
        lock=candidate/'Cargo.lock';data=lock.read_bytes()
        tracked=subprocess.run(['git','show',sha+':Cargo.lock'],cwd=candidate,check=True,capture_output=True,timeout=60).stdout
        require(data==tracked,'lockfile differs from candidate commit')
        packages=tomllib.loads(data.decode())['package']
        report['lock_sha256']=hashlib.sha256(data).hexdigest()
        report['packages']=len(packages)
        report['registry_packages']=sum(p.get('source','').startswith('registry+') for p in packages)
        report['scanner_version']=command(['cargo','audit','--version'])
        validate_version(report['scanner_version'])
        with tempfile.TemporaryDirectory(prefix='rustcache-audit-') as tmp:
            root=pathlib.Path(tmp);db=root/'advisory-db'
            command(['git','clone','--depth','1',DB,str(db)],root,300)
            report['advisory_db_revision']=command(['git','rev-parse','HEAD'],db)
            report['advisory_db_commit_time']=command(['git','show','-s','--format=%cI','HEAD'],db)
            report['audit_unix_seconds']=int(time.time());save()
            # Run outside either checkout, no repository-local audit.toml.
            env={**os.environ,'CARGO_HOME':str(root/'cargo-home')}
            pathlib.Path(env['CARGO_HOME']).mkdir()
            scanner=pathlib.Path(command(['which','cargo-audit'])).resolve(strict=True)
            with (output/'audit.json').open('wb') as out,(output/'audit.stderr.log').open('wb') as err:
                result=subprocess.run([str(scanner),'audit','--file',str(lock),'--db',str(db),'--no-fetch','--json'],
                                      cwd=root,env=env,stdout=out,stderr=err,timeout=600)
            report['scanner_exit']=result.returncode
            report['audit_sha256']=digest(output/'audit.json')
            report.update(validate(json.loads((output/'audit.json').read_bytes()),result.returncode))
            require(digest(lock)==report['lock_sha256'],'candidate lockfile changed')
            require(command(['git','rev-parse','HEAD'],db)==report['advisory_db_revision'],'advisory DB changed')
            report['complete']=True
    except Exception as exc:
        report['status']='ERROR';report['error']=str(exc)
    finally:save();print(json.dumps(report,indent=2))
    return 0 if report['complete'] and report['status']=='PASS' else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',required=True,type=pathlib.Path)
    p.add_argument('--sha',required=True)
    p.add_argument('--output',required=True,type=pathlib.Path)
    a=p.parse_args();raise SystemExit(run(a.candidate,a.sha,a.output))

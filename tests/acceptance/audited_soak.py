"""Soak the retained audited image, without rebuilding or accepting findings."""
import argparse,json,os,pathlib,subprocess,tempfile
import image_audit as trivy
from v2_release_gate import image_security,mixed,require,equal
ROOT=pathlib.Path(__file__).resolve().parents[2]

def qualify(sha,audit_run,audit):
    require(type(audit_run) is int and audit_run>0,'invalid audit run')
    equal(trivy.command(['git','rev-parse','HEAD'],ROOT),sha,'checkout SHA')
    summary=image_security(audit,sha)
    archive=trivy.verify_retained_archive(audit,summary)
    require(summary['status'] in ('PASS','REVIEW_REQUIRED'),'scan not complete')
    return summary,archive

def publish(output,report):
    # Private staging on the same filesystem. An existing evidence file
    # (including a symlink) must never be overwritten, even on a race.
    with tempfile.TemporaryDirectory(prefix='.soak-binding-',dir=output.parent) as directory:
        tmp=pathlib.Path(directory)/'report.json'
        with tmp.open('x') as out:
            json.dump(report,out,indent=2,allow_nan=False)
            out.write('\n')
            out.flush();os.fsync(out.fileno())
        os.link(tmp,output,follow_symlinks=False)

def bind_report(report,summary,sha,audit_run,raw_sha256):
    equal(report['sha'],sha,'soak SHA')
    equal(report['image_id'],summary['image_id'],'soak image ID')
    equal(report['complete'],True,'soak complete')
    require(not any(k in report for k in ('error','cleanup_error','cleanup_errors')),'runner error')
    require(not any(k in report for k in ('audit_run_id','audited_archive_sha256','audited_scan_sha256','raw_sha256')),'raw report contains binding fields')
    bound=dict(report,audit_run_id=audit_run,audited_archive_sha256=summary['image_archive_sha256'],
               audited_scan_sha256=summary['scan_sha256'],raw_sha256=raw_sha256)
    mixed(bound,1800)
    return bound

def run(sha,audit_run,audit,output):
    raw=output.with_suffix('.raw.json')
    require(not output.exists() and not raw.exists(),'output exists')
    try:
        summary,archive=qualify(sha,audit_run,audit)
        execute(sha,audit_run,summary,archive,raw,output)
    except Exception as exc:
        try:
            publish(output,{'sha':sha,'storage_format':'v2','complete':False,'audit_run_id':audit_run,'error':str(exc)})
        except FileExistsError:
            # A concurrent producer owns that path. Preserve its evidence
            # and propagate the original failure, not a second write error.
            pass
        raise

def execute(sha,audit_run,summary,archive,raw,output):
    subprocess.run(['docker','load','-i',str(archive)],check=True,timeout=300)
    image=json.loads(trivy.command(['docker','image','inspect',summary['image_id']]))[0]
    equal(image['Id'],summary['image_id'],'loaded image ID')
    equal(image['RootFS']['Layers'],summary['archive_identity']['diff_ids'],'loaded layers')
    equal(image['Config']['Labels']['org.opencontainers.image.revision'],sha,'loaded revision')
    subprocess.run(['python3',str(ROOT/'tests/mixed_stress.py'),'--image',image['Id'],
                    '--storage-format','v2','--seconds','1800','--require-image-revision','--output',str(raw)],
                   env={**os.environ,'GITHUB_SHA':sha},check=True,timeout=2400)
    raw_bytes=raw.read_bytes()
    import hashlib
    publish(output,bind_report(json.loads(raw_bytes),summary,sha,audit_run,hashlib.sha256(raw_bytes).hexdigest()))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True)
    p.add_argument('--audit-run',type=int,required=True)
    p.add_argument('--audit',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path)
    p.add_argument('--qualify-only',action='store_true')
    a=p.parse_args()
    if a.qualify_only:
        require(a.output is None,'qualification does not write soak evidence')
        qualify(a.sha,a.audit_run,a.audit)
    else:
        require(a.output is not None,'output required')
        run(a.sha,a.audit_run,a.audit,a.output)

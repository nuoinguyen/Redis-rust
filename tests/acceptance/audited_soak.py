"""Soak the retained audited image, without rebuilding or accepting findings."""
import argparse,json,os,pathlib,subprocess
import image_audit as trivy
from v2_release_gate import image_security,mixed,require,equal
ROOT=pathlib.Path(__file__).resolve().parents[2]

def run(sha,audit_run,audit,output):
    require(not output.exists() and audit_run>0,'invalid soak arguments')
    equal(trivy.command(['git','rev-parse','HEAD'],ROOT),sha,'checkout SHA')
    summary=image_security(audit,sha)
    archive=trivy.verify_retained_archive(audit,summary)
    require(summary['status'] in ('PASS','REVIEW_REQUIRED'),'scan not complete')
    subprocess.run(['docker','load','-i',str(archive)],check=True,timeout=300)
    image=json.loads(trivy.command(['docker','image','inspect',summary['image_id']]))[0]
    equal(image['Id'],summary['image_id'],'loaded image ID')
    equal(image['RootFS']['Layers'],summary['archive_identity']['diff_ids'],'loaded layers')
    equal(image['Config']['Labels']['org.opencontainers.image.revision'],sha,'loaded revision')
    subprocess.run(['python3',str(ROOT/'tests/mixed_stress.py'),'--image',image['Id'],
                    '--storage-format','v2','--seconds','1800','--require-image-revision','--output',str(output)],
                   env={**os.environ,'GITHUB_SHA':sha},check=True,timeout=2400)
    report=json.loads(output.read_bytes())
    equal(report['sha'],sha,'soak SHA')
    equal(report['image_id'],image['Id'],'soak image ID')
    equal(report['complete'],True,'soak complete')
    report.update(audit_run_id=audit_run,audited_archive_sha256=summary['image_archive_sha256'],
                  audited_scan_sha256=summary['scan_sha256'])
    mixed(report,1800)
    tmp=output.with_suffix('.binding.tmp')
    with tmp.open('x') as out:json.dump(report,out,indent=2,allow_nan=False);out.write('\n')
    tmp.replace(output)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True)
    p.add_argument('--audit-run',type=int,required=True)
    for k in ('audit','output'):p.add_argument('--'+k,type=pathlib.Path,required=True)
    a=p.parse_args();run(a.sha,a.audit_run,a.audit,a.output)

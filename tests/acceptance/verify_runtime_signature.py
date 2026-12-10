"""Verify the pinned Distroless upstream identity using Cosign.
This is a runtime-base check only, not a builder or final-image signature.
"""
import argparse,hashlib,json,pathlib,shutil,subprocess
from image_audit import pinned_nondebug_inputs,require

ISSUER='https://accounts.google.com'
IDENTITY='keyless@distroless.iam.gserviceaccount.com'

def validate_claims(payload,reference):
    digest=reference.rsplit('@',1)[1]
    require(isinstance(payload,list) and bool(payload),'missing verified signatures')
    for item in payload:
        critical=item['critical']
        require(critical['type']=='cosign container image signature','unexpected signature type')
        require(critical['image']['docker-manifest-digest']==digest,'signature subject mismatch')
    return len(payload)

def verify(recipe,output):
    output.mkdir(mode=0o700)
    inputs=pinned_nondebug_inputs(recipe.read_text())
    reference=inputs['runtime']
    # Strip the informational tag; verify the exact immutable subject.
    reference=reference.split(':nonroot@',1)[0]+'@'+reference.rsplit('@',1)[1]
    report={'status':'FAIL','runtime_reference':reference,'issuer':ISSUER,'identity':IDENTITY,
            'builder_signature':'NOT_VERIFIED','final_image_signature':'NOT_VERIFIED'}
    try:
        cosign=pathlib.Path(shutil.which('cosign') or '/nonexistent').resolve(strict=True)
        with cosign.open('rb') as f:report['verifier_sha256']=hashlib.file_digest(f,'sha256').hexdigest()
        report['verifier_version']=subprocess.check_output([str(cosign),'version'],text=True,timeout=30).strip()
        # No insecure options, no disabled transparency log, no regex identities.
        with (output/'cosign.stderr.log').open('wb') as err:
            raw=subprocess.check_output([str(cosign),'verify','--certificate-oidc-issuer',ISSUER,
                   '--certificate-identity',IDENTITY,'--output','json',reference],stderr=err,timeout=180)
        count=validate_claims(json.loads(raw),reference)
        (output/'verified-signatures.json').write_bytes(raw)
        report.update(status='PASS',verified_signatures=count,signature_output_sha256=hashlib.sha256(raw).hexdigest())
    except Exception as exc:
        report['error']=str(exc)
    (output/'runtime-signature.json').write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
    return 0 if report['status']=='PASS' else 1

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--recipe',required=True,type=pathlib.Path)
    p.add_argument('--output',required=True,type=pathlib.Path)
    a=p.parse_args();raise SystemExit(verify(a.recipe,a.output))

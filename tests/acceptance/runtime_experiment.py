"""Compare the isolated runtime experiment with the frozen baseline observation.
Different scan database revisions are NOT proof of advisory remediation.
Never changes release_authorized or security gate status.
"""
import argparse,json,pathlib
from v2_release_gate import image_security,require,equal
from image_audit import verify_retained_archive
BASELINE={'candidate_sha':'89752f59c3bf602fb11e54d528321cd54b531c2e',
          'image_id':'sha256:dfe052dfd00373bf196825932f3c6cbf02431d68bd82bcda3a340083366cbd80',
          'scan_sha256':'ae4b4d1e4f57e4899c31cfe539cb0d35e234b1091e6dc243799962844e539d08',
          'database_sha256':'59c9d4a8372b375037e49cbb8d12f8862ca1d539c07490352559d6eeb8c93d40',
          'os_packages':78,'findings':184,'high':46,'critical':0}
def comparison(summary):
    equal(summary['runtime_base'],'distroless-cc-debian13-debug-nonroot','runtime experiment')
    actual={'candidate_sha':summary['candidate_sha'],'image_id':summary['image_id'],
            'scan_sha256':summary['scan_sha256'],'database_sha256':summary['database_sha256'],
            'os_packages':summary['os_packages'],'findings':summary['findings'],
            'high':summary['findings_by_severity']['HIGH'],'critical':summary['findings_by_severity']['CRITICAL']}
    return {'baseline':BASELINE,'experiment':actual,
            'package_count_delta':actual['os_packages']-BASELINE['os_packages'],
            'finding_count_delta':actual['findings']-BASELINE['findings'],
            'same_database_digest':actual['database_sha256']==BASELINE['database_sha256'],
            'experiment_security_status':summary['status'],'release_authorized':False,
            'scope':'observational comparison only; scanner OS inventory may not cover BusyBox or other non-dpkg files'}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True)
    for k in ('audit','output'):p.add_argument('--'+k,required=True,type=pathlib.Path)
    a=p.parse_args()
    summary=image_security(a.audit,a.sha)
    verify_retained_archive(a.audit,summary)
    with a.output.open('x') as out:json.dump(comparison(summary),out,indent=2,allow_nan=False);out.write('\n')
if __name__=='__main__':main()

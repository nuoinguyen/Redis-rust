"""Create a current exact-SHA review queue from validated image scan content.

No vulnerability waiver, exploitability assertion, independent approval or
release authority. Scanner-reported fixes are candidates for investigation.
"""
import argparse,collections,hashlib,json,pathlib,re
from evidence import require,equal
from image_audit import validate_scan,triage_findings,SEVERITIES
from v2_release_gate import image_security
from runtime_sbom import package_components

def register(scan_bytes,summary,sha):
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA')
    equal(summary['candidate_sha'],sha,'candidate SHA')
    equal(summary['complete'],True,'scan complete')
    equal(summary['storage_format'],'v2','format')
    equal(summary['runtime_variant'],'original','candidate image variant')
    require(not any(k in summary for k in ('error','cleanup_error','cleanup_errors')),'scan execution error')
    digest=hashlib.sha256(scan_bytes).hexdigest()
    equal(summary['scan_sha256'],digest,'scan digest')
    require(re.fullmatch('sha256:[0-9a-f]{64}',summary['image_id']) is not None,'image ID')
    require(re.fullmatch('[0-9a-f]{64}',summary['image_archive_sha256']) is not None,'archive digest')
    raw=json.loads(scan_bytes)
    counts=validate_scan(raw,summary['image_id'],summary['archive_identity'])
    for k,v in counts.items():equal(summary[k],v,k)
    equal(summary['triage'],triage_findings(raw),'triage')
    findings=[];seen=set();inventory={}
    # Reuse the scanner inventory parser that reconstructs Debian epochs
    # from PURL and verifies the exact package ID. Version alone is not
    # canonical and may not even be present in a Trivy package row.
    for pkg in package_components(raw,summary['os_packages']):
        name,version=pkg['name'],pkg['version']
        pid=name+'@'+version
        require(pid not in inventory,'duplicate package ID')
        inventory[pid]=(name,version)
    for row in raw['Results']:
        if row.get('Class')!='os-pkgs':continue
        for v in row.get('Vulnerabilities') or []:
            pid=v['PkgID'];advisory=v['VulnerabilityID']
            name=v['PkgName'];version=v['InstalledVersion']
            require(inventory.get(pid)==(name,version),'advisory inventory mismatch')
            identity=(pid,advisory)
            require(identity not in seen,'duplicate advisory/package finding');seen.add(identity)
            fixed=v.get('FixedVersion') or None
            require(fixed is None or type(fixed) is str,'invalid fixed version')
            severity=v['Severity']
            action='INVESTIGATE_REPORTED_FIX' if fixed else 'ASSESS_APPLICABILITY_AND_UPSTREAM_STATUS'
            findings.append(dict(package_id=pid,package=name,installed_version=version,advisory=advisory,
                severity=severity,fixed_version=fixed,scanner_status=v.get('Status'),
                action=action,disposition='PENDING_REVIEW',applicability='NOT_ASSESSED',
                reviewer=None,release_authorized=False))
    equal(len(inventory),summary['os_packages'],'inventory coverage')
    equal(len(findings),summary['findings'],'finding coverage')
    distribution=dict.fromkeys(SEVERITIES,0)
    for row in findings:distribution[row['severity']]+=1
    equal(distribution,summary['findings_by_severity'],'severity coverage')
    findings.sort(key=lambda r:(-SEVERITIES.index(r['severity']),r['fixed_version'] is None,r['package_id'],r['advisory']))
    return dict(schema=1,candidate_sha=sha,image_id=summary['image_id'],scan_sha256=digest,
        archive_sha256=summary['image_archive_sha256'],scope='CURRENT_EXACT_SHA_ADVISORY_REGISTER',
        complete=True,scan_status=summary['status'],security_approval='PENDING',
        release_authorized=False,findings_count=len(findings),severity_counts=distribution,
        action_counts=dict(collections.Counter(row['action'] for row in findings)),findings=findings,
        caveat='Scanner observations only; a reported fix is not proof of availability or remediation, and absence of a fix is not risk acceptance.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True);p.add_argument('--audit',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
    # Full existing content gate checks scanner identity, runtime regression,
    # effective recipe, database freshness at scan time and raw scan digest.
    try:
        summary=image_security(a.audit,a.sha)
        report=register((a.audit/'scan.json').read_bytes(),summary,a.sha)
    except (OSError,ValueError,TypeError,KeyError,IndexError,OverflowError,AttributeError) as exc:
        report=dict(schema=1,candidate_sha=a.sha,complete=False,error=str(exc),release_authorized=False,security_approval='PENDING')
    with a.output.open('x') as f:json.dump(report,f,indent=2,allow_nan=False)
    if not report['complete']:print('advisory register validation failed: '+report['error'])
    return 0 if report['complete'] else 1
if __name__=='__main__':raise SystemExit(main())

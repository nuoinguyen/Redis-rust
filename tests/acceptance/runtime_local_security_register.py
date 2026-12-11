"""Create an unresolved advisory register from the exact pinned physical scan.

Not a fresh scan, VEX analysis, or authority to waive findings.
"""
import argparse,collections,json,pathlib
from runtime_prune_full_scale import SHA,PHYSICAL_IMAGE,PHYSICAL_SCAN_SHA256,report_snapshot,require
from runtime_prune_rescan import inventory
from runtime_local_acceptance import exact

def register(raw,scan_digest):
    exact(scan_digest,PHYSICAL_SCAN_SHA256,'pinned physical scan digest')
    exact(raw['Metadata']['ImageID'],PHYSICAL_IMAGE,'image ID')
    packages,findings=inventory(raw)
    exact(len(packages),12,'package inventory count')
    exact(len(findings),26,'finding count')
    severities=collections.Counter(v['Severity'] for v in findings.values())
    exact(dict(severities),{'MEDIUM':13,'LOW':10,'UNKNOWN':3},'severity distribution')
    rows=[]
    for (pkg,advisory),v in sorted(findings.items()):
        require(type(advisory) is str and bool(advisory),'invalid advisory')
        rows.append(dict(package_id=pkg,advisory=advisory,**v,
            disposition='PENDING_REVIEW',applicability='NOT_ASSESSED',
            remediation='NOT_ASSESSED',reviewer=None))
    return dict(scope='HISTORICAL_PHYSICAL_SCAN_REGISTER',candidate_sha=SHA,image_id=PHYSICAL_IMAGE,
        scan_sha256=scan_digest,release_authorized=False,security_approval='PENDING',
        findings_count=len(rows),severity_counts=dict(severities),findings=rows,
        caveat='Pinned historical scanner observations only; no fresh vulnerability or exploitability assessment.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scan',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    raw,h=report_snapshot(a.scan)
    result=register(raw,h)
    with a.output.open('x') as f:json.dump(result,f,indent=2,allow_nan=False)

if __name__=='__main__':main()

import copy,hashlib,json,unittest
from runtime_candidate_security_register import register
from image_audit import validate_scan,triage_findings
SHA='a'*40;IMAGE='sha256:'+'b'*64
def fixture():
    layers=['sha256:'+'c'*64]
    archive={'config_id':IMAGE,'diff_ids':layers}
    pkg={'ID':'libfoo@1:2.0-1','Name':'libfoo','Arch':'amd64',
         'Identifier':{'PURL':'pkg:deb/debian/libfoo@2.0-1?arch=amd64&epoch=1'}}
    raw={'SchemaVersion':2,'ArtifactType':'container_image',
         'Metadata':{'ImageID':IMAGE,'DiffIDs':layers,'ImageConfig':{'rootfs':{'diff_ids':layers}},'OS':{'Family':'debian'}},
         'Results':[{'Class':'os-pkgs','Packages':[pkg],'Vulnerabilities':[
            {'PkgID':'libfoo@1:2.0-1','PkgName':'libfoo','InstalledVersion':'1:2.0-1','VulnerabilityID':'CVE-TEST-1','Severity':'MEDIUM','FixedVersion':'2'},
            {'PkgID':'libfoo@1:2.0-1','PkgName':'libfoo','InstalledVersion':'1:2.0-1','VulnerabilityID':'CVE-TEST-2','Severity':'LOW'}]}]}
    summary=dict(candidate_sha=SHA,complete=True,storage_format='v2',runtime_variant='original',
        image_id=IMAGE,image_archive_sha256='d'*64,archive_identity=archive)
    return raw,summary
def bind(raw,summary):
    data=json.dumps(raw).encode()
    summary.update(scan_sha256=hashlib.sha256(data).hexdigest(),**validate_scan(raw,IMAGE,summary['archive_identity']))
    summary['triage']=triage_findings(raw)
    return data,summary
class RegisterTests(unittest.TestCase):
    def test_review_queue(self):
        data,s=bind(*fixture());r=register(data,s,SHA)
        self.assertEqual(r['findings_count'],2)
        self.assertEqual(r['findings'][0]['installed_version'],'1:2.0-1')
        self.assertEqual(r['findings'][0]['action'],'INVESTIGATE_REPORTED_FIX')
        self.assertEqual(r['findings'][1]['action'],'ASSESS_APPLICABILITY_AND_UPSTREAM_STATUS')
        self.assertEqual(r['scan_status'],'REVIEW_REQUIRED')
        self.assertFalse(r['release_authorized'])
        self.assertTrue(all(v['reviewer'] is None and v['disposition']=='PENDING_REVIEW' for v in r['findings']))
    def test_zero_findings_does_not_approve(self):
        raw,s=fixture();raw['Results'][0]['Vulnerabilities']=[]
        data,s=bind(raw,s);r=register(data,s,SHA)
        self.assertEqual(r['scan_status'],'PASS');self.assertEqual(r['findings'],[])
        self.assertEqual(r['security_approval'],'PENDING')
    def test_identity_and_coverage(self):
        data,s=bind(*fixture())
        for k,v in [('candidate_sha','e'*40),('scan_sha256','f'*64),('findings',1),('complete',False),('status','PASS')]:
            with self.subTest(k=k),self.assertRaises(ValueError):register(data,dict(s,**{k:v}),SHA)
        with self.assertRaises(ValueError):register(data+b' ',s,SHA)
    def test_rebound_corrupt_inventory(self):
        for mode in ('duplicate','wrong_version','wrong_package','duplicate_package'):
            raw,s=fixture();row=raw['Results'][0]
            if mode=='duplicate':row['Vulnerabilities'].append(copy.deepcopy(row['Vulnerabilities'][0]))
            elif mode=='wrong_version':row['Vulnerabilities'][0]['InstalledVersion']='9'
            elif mode=='wrong_package':row['Vulnerabilities'][0]['PkgID']='missing'
            else:row['Packages'].append(copy.deepcopy(row['Packages'][0]))
            data,s=bind(raw,s)
            with self.subTest(mode=mode),self.assertRaises(ValueError):register(data,s,SHA)
if __name__=='__main__':unittest.main()

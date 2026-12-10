import copy,datetime,unittest
from image_audit import validate_scan,validate_db
class ImageAuditTests(unittest.TestCase):
    def test_scan(self):
        image='sha256:'+'a'*64
        x={'SchemaVersion':2,'ArtifactType':'container_image','Metadata':{'ImageID':image,'OS':{'Family':'debian'}},
            'Results':[{'Class':'os-pkgs','Packages':[{'Name':'libc6'}]}]}
        self.assertEqual(validate_scan(x,image)['status'],'PASS')
        x['Results'][0]['Vulnerabilities']=[{'VulnerabilityID':'test','PkgName':'libc6','Severity':'HIGH'}]
        self.assertEqual(validate_scan(x,image)['status'],'REVIEW_REQUIRED')
        for change in (lambda y:y['Metadata'].update(ImageID='wrong'),lambda y:y.update(Results=[]),
                       lambda y:y['Results'][0].update(Packages=[]),lambda y:y['Metadata']['OS'].update(EOSL=True)):
            y=copy.deepcopy(x);change(y)
            with self.assertRaises(ValueError):validate_scan(y,image)
    def test_database_freshness(self):
        now=datetime.datetime(2026,12,10,tzinfo=datetime.timezone.utc)
        self.assertEqual(validate_db({'UpdatedAt':now.isoformat()},now),0)
        with self.assertRaises(ValueError):validate_db({'UpdatedAt':'2026-12-01T00:00:00Z'},now)
if __name__=='__main__':unittest.main()

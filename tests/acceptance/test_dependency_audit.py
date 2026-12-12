import unittest
from dependency_audit import validate,validate_version
class AuditTests(unittest.TestCase):
    def test_scanner_version(self):
        validate_version('cargo-audit 0.23.0')
        validate_version('cargo-audit-audit 0.23.0')
        for invalid in ('cargo-audit 0.23.1','cargo-audit-audit 0.23.0-rc.1','other 0.23.0','cargo-audit 0.23.0 extra'):
            with self.assertRaises(ValueError):validate_version(invalid)
    def test_clean_and_findings(self):
        raw={'vulnerabilities':{'found':False,'count':0,'list':[]},'warnings':{}}
        self.assertEqual(validate(raw,0)['status'],'PASS')
        with self.assertRaises(ValueError):validate(raw,2)
        with self.assertRaises(ValueError):validate(raw,1)
        raw['warnings']={'unmaintained':[{'advisory':{'id':'test'}}]}
        self.assertEqual(validate(raw,0)['status'],'REVIEW_REQUIRED')
        raw['vulnerabilities']={'found':True,'count':1,'list':[{}]}
        self.assertEqual(validate(raw,1)['status'],'REVIEW_REQUIRED')
        with self.assertRaises(ValueError):validate(raw,0)
        raw['vulnerabilities']['count']=2
        with self.assertRaises(ValueError):validate(raw,1)
if __name__=='__main__':unittest.main()

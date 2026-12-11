import unittest
from cwemap_approach import Patch, Taxonomy, htr_v4

class TestHTR(unittest.TestCase):
    def test_no_evidence_abstains_under_default_policy(self):
        train=[Patch('t','r','c','f','a','b',('CWE-1','CWE-2'),'train')]
        tax=Taxonomy(train)
        result=htr_v4([],[],tax,{'t':('CWE-1','CWE-2')},5,'fusion20','abstain')
        self.assertEqual(result['status'],'NO_MATCHED_EVIDENCE')
        self.assertEqual(result['path'],[])

if __name__=='__main__': unittest.main()

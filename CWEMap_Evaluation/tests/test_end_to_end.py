import unittest
from cwemap_approach import Patch, evaluate

class TestEvaluation(unittest.TestCase):
    def test_variable_depth_metrics_require_complete_predictions(self):
        patches=[Patch('a','r','c','f','','',('CWE-1','CWE-2'),'test'),Patch('b','r','d','g','','',('CWE-3','CWE-4'),'test')]
        pred=[{'key':'a','path':['CWE-1','CWE-2']},{'key':'b','path':['CWE-3','CWE-4']}]
        m=evaluate(patches,pred)
        self.assertEqual(m['path_exact_accuracy'],1.0)
        self.assertEqual(m['path_fraction_pf'],1.0)
        self.assertEqual(m['depth_2']['n'],2)

if __name__=='__main__': unittest.main()

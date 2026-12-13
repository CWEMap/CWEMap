import unittest
from tools.paired_bootstrap_metrics import paired_bootstrap

class PairedBootstrapTests(unittest.TestCase):
    def test_deterministic_positive_paired_difference(self):
        proposed={f"k{i}":{"gold":("CWE-664","CWE-706","CWE-22"),"pred":("CWE-664","CWE-706","CWE-22")} for i in range(12)}
        baseline={f"k{i}":{"gold":("CWE-664","CWE-706","CWE-22"),"pred":("CWE-664","CWE-706","CWE-400")} for i in range(12)}
        a=paired_bootstrap(proposed,baseline,rounds=100,seed=7,depth=3)
        b=paired_bootstrap(proposed,baseline,rounds=100,seed=7,depth=3)
        self.assertEqual(a,b)
        self.assertGreater(a["differences"]["macro_f1"]["observed"],0)
        self.assertGreater(a["differences"]["path_exact_accuracy"]["observed"],0)

    def test_mismatched_keys_rejected(self):
        a={"x":{"gold":("CWE-1",),"pred":("CWE-1",)}}
        b={"y":{"gold":("CWE-1",),"pred":("CWE-1",)}}
        with self.assertRaises(ValueError): paired_bootstrap(a,b,10,1,1)

if __name__=="__main__": unittest.main()

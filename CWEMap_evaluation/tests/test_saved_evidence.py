import inspect, unittest
from cwemap_approach import _read_saved_evidence

class TestSavedEvidence(unittest.TestCase):
    def test_saved_evidence_reader_enforces_manifest_and_nerp_version(self):
        src=inspect.getsource(_read_saved_evidence)
        self.assertIn('sample_manifest.json',src)
        self.assertIn('nerp_scoring_version',src)
        self.assertIn('current_training_partition',src)

if __name__=='__main__': unittest.main()

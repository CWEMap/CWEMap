import unittest
from cwemap_approach import Patch

class TestPVR(unittest.TestCase):
    def test_patch_views_are_phase_aware_and_label_independent(self):
        p=Patch('k','repo','commit','a.c','int x = input;','if (input > 0) { int x = input; }',('CWE-1',),'train')
        views=p.analysis_file_records('pvr')
        self.assertTrue(views)
        self.assertTrue(any('before' in x and 'after' in x for x in views))
        p2=Patch('k','repo','commit','a.c','int x = input;','if (input > 0) { int x = input; }',('CWE-999',),'train')
        self.assertEqual(p.analysis_file_records('pvr'),p2.analysis_file_records('pvr'))

if __name__=='__main__': unittest.main()

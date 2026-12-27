import inspect
import unittest
from cwemap_approach import Patch, ProgramGraphBuilder
from cwemap_pipeline import TripleExtractor, CWEMapRetriever, run_patch, run_sea

class TestLabelIsolation(unittest.TestCase):
    def test_active_matching_and_graph_methods_do_not_read_patch_label(self):
        for fn in (ProgramGraphBuilder.build, run_patch, run_sea, CWEMapRetriever.__init__, TripleExtractor._input):
            self.assertNotIn(".label", inspect.getsource(fn), fn.__name__)

    def test_prompt_payload_label_and_identifier_isolation(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        with TemporaryDirectory() as tmp:
            a = Patch("k","repo","sha","A.c","CWE-22 CVE-2023-1234 input","check(input)",("CWE-22",),"test")
            b = Patch("k","repo","sha","A.c","CWE-22 CVE-2023-1234 input","check(input)",("CWE-20",),"test")
            extractor = TripleExtractor("openai","fixture",Path(tmp))
            self.assertEqual(extractor._input(a),extractor._input(b))
            self.assertNotIn("CWE-22",repr(extractor._input(a)))
            self.assertNotIn("CVE-2023-1234",repr(extractor._input(a)))

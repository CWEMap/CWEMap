import unittest
import math
from types import SimpleNamespace
from cwemap_approach import ROOT
from cwemap_pipeline import htr_decode

class TestHTR(unittest.TestCase):
    def setUp(self):
        self.tax = SimpleNamespace(children={ROOT: ["CWE-1"], "CWE-1": ["CWE-2", "CWE-3"], "CWE-2": ["CWE-4", "CWE-5"]})
        self.paths = {"a": ("CWE-1", "CWE-2"), "b": ("CWE-1", "CWE-3")}
        self.rows = [{"reference": "a", "nerp_score": .8, "phases": ["before", "delta"]},
                     {"reference": "b", "nerp_score": .2, "phases": ["before", "delta"]}]

    def test_abstention(self):
        self.assertEqual(htr_decode([], self.paths, self.tax)["path"], [])
        invalid = htr_decode(self.rows, {}, self.tax)
        self.assertEqual(invalid["confidence"], 0)
        self.assertEqual(invalid["status"], "NO_TAXONOMY_VALID_PATH")

    def test_supported_terminal_even_with_taxonomy_children(self):
        result = htr_decode(self.rows, self.paths, self.tax, weights=(.75,.25))
        self.assertEqual(result["path"], list(self.paths["a"]))
        expected = .75 * math.exp(.8)/(math.exp(.8)+math.exp(.2)) + .25/2
        self.assertAlmostEqual(result["ranking"][0]["score"], expected)
        self.assertEqual(len(result["ranking"]), 2)
        self.assertAlmostEqual(result["confidence_components"]["phase_coverage"], 2/3)
        self.assertAlmostEqual(result["confidence_components"]["candidate_separation"], 2*expected-1)

    def test_single_candidate_margin_is_zero(self):
        result = htr_decode(self.rows[:1], self.paths, self.tax)
        self.assertEqual(result["path"], list(self.paths["a"]))
        self.assertEqual(result["confidence_components"]["candidate_separation"], 0)
        self.assertAlmostEqual(result["confidence_components"]["prediction_score_support"], 1)

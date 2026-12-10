import unittest
from tools.recompute_metrics import calculate


class IndependentMetricTests(unittest.TestCase):
    def test_variable_depth_metrics_and_prefix_fraction(self):
        records = [
            {"key": "a", "ground_truth_path": ["CWE-1", "CWE-2"], "path": ["CWE-1", "CWE-2"]},
            {"key": "b", "ground_truth_path": ["CWE-1", "CWE-3", "CWE-4"], "path": ["CWE-1", "CWE-X", "CWE-4"]},
        ]
        result = calculate(records)
        self.assertEqual(result["depth_1"]["n"], 2)
        self.assertEqual(result["depth_2"]["n"], 2)
        self.assertEqual(result["depth_3"]["n"], 1)
        self.assertAlmostEqual(result["path_fraction_pf"], (1.0 + 1.0 / 3.0) / 2.0)
        self.assertAlmostEqual(result["path_exact_accuracy"], 0.5)

    def test_duplicate_prediction_keys_rejected(self):
        records = [
            {"key": "a", "ground_truth_path": ["CWE-1"], "path": ["CWE-1"]},
            {"key": "a", "ground_truth_path": ["CWE-1"], "path": ["CWE-1"]},
        ]
        with self.assertRaises(ValueError):
            calculate(records)


if __name__ == "__main__":
    unittest.main()

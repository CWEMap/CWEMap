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

    def test_current_pipeline_prediction_schema(self):
        records = [
            {"key": "a", "ground_truth": ["CWE-1", "CWE-2"],
             "prediction": ["CWE-1", "CWE-2"]},
            {"key": "b", "ground_truth": ["CWE-1", "CWE-3"],
             "prediction": ["CWE-1", "CWE-X"]},
        ]
        result = calculate(records)
        self.assertEqual(result["depth_1"]["n"], 2)
        self.assertAlmostEqual(result["depth_1"]["accuracy"], 1.0)
        self.assertAlmostEqual(result["depth_2"]["accuracy"], 0.5)
        self.assertAlmostEqual(result["path_exact_accuracy"], 0.5)

    def test_current_pipeline_schema_matches_stored_test_metrics(self):
        import tempfile
        import json
        from pathlib import Path
        from tools.recompute_metrics import main
        records = [
            {"key": "a", "ground_truth": ["CWE-1"], "prediction": ["CWE-1"]},
            {"key": "b", "ground_truth": ["CWE-2"], "prediction": ["CWE-1"]},
        ]
        expected = calculate(records)
        with tempfile.TemporaryDirectory() as tmp:
            pred = Path(tmp) / "test_predictions.json"
            metrics = Path(tmp) / "test_metrics.json"
            pred.write_text(json.dumps(records), encoding="utf-8")
            metrics.write_text(json.dumps(expected), encoding="utf-8")
            import sys
            old_argv = sys.argv
            try:
                sys.argv = ["recompute_metrics.py", str(pred), "--compare", str(metrics)]
                self.assertEqual(main(), 0)
            finally:
                sys.argv = old_argv


if __name__ == "__main__":
    unittest.main()

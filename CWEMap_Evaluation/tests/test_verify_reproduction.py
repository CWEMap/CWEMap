import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys

from tools.verify_reproduction import main


class VerifyReproductionTests(unittest.TestCase):
    def test_compares_current_pipeline_prediction_and_metric_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            left = base / "reference"
            right = base / "replica"
            left.mkdir()
            right.mkdir()
            predictions = [
                {"key": "a", "ground_truth": ["CWE-1"], "prediction": ["CWE-1"], "status": "OK"}
            ]
            metrics = {
                "depth_1": {"n": 1, "weighted_f1": 1.0, "macro_f1": 1.0,
                            "mcc": 1.0, "accuracy": 1.0},
                "path_fraction_pf": 1.0, "path_exact_accuracy": 1.0,
                "abstention_rate": 0.0, "evaluated_max_depth": 1,
                "path_fraction_definition": "mean_correct_contiguous_prefix_length_over_gold_path_length",
            }
            for folder in (left, right):
                (folder / "test_predictions.json").write_text(json.dumps(predictions), encoding="utf-8")
                (folder / "test_metrics.json").write_text(json.dumps(metrics), encoding="utf-8")
            argv = ["verify_reproduction.py", str(left), str(right)]
            with patch.object(sys, "argv", argv):
                self.assertEqual(main(), 0)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations
import importlib.util
import io
import tokenize
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_fixture(base):
    data = base / "data"
    data.mkdir()
    taxonomy = base / "taxonomy.csv"
    taxonomy.write_text(
        "CWE-ID,Related Weaknesses,Name,Description,Extended Description\n"
        "1,,Root,Root weakness,\n"
        '2,"NATURE:ChildOf:CWE ID:1:VIEW ID:1000",Middle A,Middle A,\n'
        '3,"NATURE:ChildOf:CWE ID:2:VIEW ID:1000",Leaf A,Leaf A,\n'
        '4,"NATURE:ChildOf:CWE ID:2:VIEW ID:1000",Leaf B,Leaf B,\n'
        '5,"NATURE:ChildOf:CWE ID:1:VIEW ID:1000",Middle B,Middle B,\n'
        '6,"NATURE:ChildOf:CWE ID:5:VIEW ID:1000",Leaf C,Leaf C,\n',
        encoding="utf-8",
    )
    records = {
        "train": [
            ("train-a", ["CWE-1", "CWE-2", "CWE-3"]),
            ("train-b", ["CWE-1", "CWE-2", "CWE-4"]),
            ("train-c", ["CWE-1", "CWE-5", "CWE-6"]),
        ],
        "validation": [("validation-a", ["CWE-1", "CWE-2", "CWE-3"])],
        "test": [("test-a", ["CWE-1", "CWE-2", "CWE-4"])],
    }
    for split, items in records.items():
        rows = []
        for commit, path in items:
            rows.append({
                "repo": "https://github.com/example/project",
                "commit_id": commit,
                "path_list": path,
                "file_name": "src/example.py",
                "REM_DIFF": "old_value = input()",
                "ADD_DIFF": "validate(input())",
                "method_context": "def update(): pass",
                "msg": "Validate input before use",
                "vulnerability_description": "Untrusted input is used without validation",
            })
        (data / f"{split}_set.json").write_text(json.dumps(rows), encoding="utf-8")
    return data, taxonomy


class BaselinePackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.treevul = load_module("treevul_module", "treevul.py")
        cls.vpfinder = load_module("vpfinder_module", "vpfinder.py")
        cls.vanilla = load_module("vanilla_module", "vanilla_llm.py")
        cls.vulread = load_module("vulread_module", "vulread.py")

    def test_source_files_contain_no_comment_tokens(self):
        for path in ROOT.rglob("*.py"):
            source = path.read_text(encoding="utf-8")
            comments = [token for token in tokenize.generate_tokens(io.StringIO(source).readline)
                        if token.type == tokenize.COMMENT]
            self.assertEqual(comments, [], str(path))

    def test_python_entry_points_and_help(self):
        for filename in ("treevul.py", "vpfinder.py", "vanilla_llm.py"):
            result = subprocess.run([sys.executable, str(ROOT / filename), "--help"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([sys.executable, str(ROOT / "vulread.py"), "--help"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("prepare", "distill", "train", "infer", "evaluate"):
            result = subprocess.run([sys.executable, str(ROOT / "vulread.py"), command, "--help"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_protocol_loading_for_all_baselines(self):
        with tempfile.TemporaryDirectory() as temporary:
            data, taxonomy = write_fixture(Path(temporary))
            for module in (self.treevul, self.vpfinder, self.vanilla):
                train, validation, test, children, path_by_leaf, stats = module._load_protocol(
                    data, "treevul", taxonomy)
                self.assertEqual(len(train), 3)
                self.assertEqual(len(validation), 1)
                self.assertEqual(len(test), 1)
                self.assertEqual(train[0]["true_path"][0], "CWE-1")
                self.assertTrue(stats["repository_overlap_allowed"])
            train, validation, test, children, cwe_text, path_by_leaf, stats = self.vulread._load_protocol(
                data, "treevul", taxonomy)
            self.assertEqual((len(train), len(validation), len(test)), (3, 1, 1))
            self.assertIn("CWE-3", cwe_text)


    def test_cross_partition_commit_groups_are_excluded(self):
        with tempfile.TemporaryDirectory() as temporary:
            data, taxonomy = write_fixture(Path(temporary))
            validation_path = data / "validation_set.json"
            validation_rows = json.loads(validation_path.read_text(encoding="utf-8"))
            train_rows = json.loads((data / "train_set.json").read_text(encoding="utf-8"))
            validation_rows.append(train_rows[0])
            validation_path.write_text(json.dumps(validation_rows), encoding="utf-8")
            for module in (self.treevul, self.vpfinder, self.vanilla):
                train, validation, test, children, path_by_leaf, stats = module._load_protocol(
                    data, "treevul", taxonomy)
                self.assertEqual(len(train), 2)
                self.assertEqual(len(validation), 1)
                self.assertEqual(stats["training_reference_filter"]["conflicting_partition_groups_excluded"], 1)
            train, validation, test, children, cwe_text, path_by_leaf, stats = self.vulread._load_protocol(
                data, "treevul", taxonomy)
            self.assertEqual((len(train), len(validation), len(test)), (2, 1, 1))
            self.assertEqual(stats["training_reference_filter"]["conflicting_partition_groups_excluded"], 1)

    def test_prediction_contract_for_neural_and_llm_baselines(self):
        example = {"example_id": "repo::sha", "commit_key": "repo::sha", "commit_sha": "sha",
                   "true_cwe": "CWE-3", "true_path": ["CWE-1", "CWE-2", "CWE-3"]}
        children = {"__ROOT__": {"CWE-1"}, "CWE-1": {"CWE-2"}, "CWE-2": {"CWE-3"}}
        for module in (self.treevul, self.vpfinder, self.vanilla):
            row = module._make_prediction(example, example["true_path"], children)
            self.assertEqual(row["key"], example["commit_key"])
            self.assertEqual(row["ground_truth"], example["true_path"])
            self.assertEqual(row["prediction"], example["true_path"])
        row = self.vulread._make_prediction(example, example["true_path"], children)
        self.assertEqual(row["key"], example["commit_key"])
        self.assertEqual(row["ground_truth"], example["true_path"])
        self.assertEqual(row["prediction"], example["true_path"])

    def test_vulread_gradient_accumulation_resolution(self):
        args = SimpleNamespace(per_device_batch_size=2, effective_batch_size=16,
                               gradient_accumulation_steps=64)
        resolved = self.vulread._resolve_accumulation(args)
        self.assertEqual(resolved, 16)
        self.assertEqual(args.gradient_accumulation_steps, 8)
        args.effective_batch_size = 15
        with self.assertRaises(ValueError):
            self.vulread._resolve_accumulation(args)

    def test_vulread_orpo_loss_is_finite_and_differentiable(self):
        import torch
        from types import SimpleNamespace as Namespace

        class TinyModel(torch.nn.Module):
            def __init__(self):
                super().__init__()
                self.embedding = torch.nn.Embedding(16, 8)
                self.output = torch.nn.Linear(8, 16)

            def forward(self, input_ids, attention_mask=None, use_cache=False):
                return Namespace(logits=self.output(self.embedding(input_ids)))

        model = TinyModel()
        chosen = {"input_ids": torch.tensor([[1, 2, 3, 4]]),
                  "attention_mask": torch.ones((1, 4), dtype=torch.long),
                  "labels": torch.tensor([[-100, -100, 3, 4]])}
        rejected = {"input_ids": torch.tensor([[1, 2, 5, 6]]),
                    "attention_mask": torch.ones((1, 4), dtype=torch.long),
                    "labels": torch.tensor([[-100, -100, 5, 6]])}
        loss, metrics = self.vulread._orpo_loss(model, chosen, rejected, 0.1)
        self.assertTrue(torch.isfinite(loss).item())
        self.assertTrue(all(value == value for value in metrics.values()))
        loss.backward()
        self.assertIsNotNone(model.output.weight.grad)

    def test_paired_bootstrap_accepts_baseline_output_contract(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            rows = [
                {"key": "a", "ground_truth": ["CWE-1", "CWE-2", "CWE-3"],
                 "prediction": ["CWE-1", "CWE-2", "CWE-3"]},
                {"key": "b", "ground_truth": ["CWE-1", "CWE-2", "CWE-4"],
                 "prediction": ["CWE-1", "CWE-2", "CWE-3"]},
            ]
            proposed = base / "proposed.json"
            baseline = base / "baseline.json"
            proposed.write_text(json.dumps(rows), encoding="utf-8")
            baseline.write_text(json.dumps(rows), encoding="utf-8")
            spec = importlib.util.spec_from_file_location("bootstrap_module", ROOT / "tools" / "paired_bootstrap_metrics.py")
            bootstrap = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(bootstrap)
            p = bootstrap.load_predictions(proposed)
            b = bootstrap.load_predictions(baseline)
            result = bootstrap.paired_bootstrap(p, b, rounds=20, seed=42, depth=3)
            self.assertEqual(result["n"], 2)
            self.assertEqual(result["rounds"], 20)


if __name__ == "__main__":
    unittest.main()

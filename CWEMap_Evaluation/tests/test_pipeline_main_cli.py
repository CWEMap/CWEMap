import csv
import hashlib
import os
import subprocess
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cwemap_approach as core
import cwemap_pipeline as engine


TRIPLES = {
    "before": [{"head": "src/Upload.java::upload(String)::name",
                "relation": "flows_to", "tail": "src/Upload.java::upload(String)::open",
                "head_type": "untrusted_input", "tail_type": "operation",
                "evidence_status": "observed"}],
    "delta": [{"head": "src/Upload.java::upload(String)::name",
               "relation": "checked_by", "tail": "src/Upload.java::upload(String)::guard",
               "head_type": "untrusted_input", "tail_type": "validation_check",
               "evidence_status": "observed"}],
    "after": [{"head": "src/Upload.java::upload(String)::guard",
               "relation": "guards", "tail": "src/Upload.java::upload(String)::open",
               "head_type": "validation_check", "tail_type": "operation",
               "evidence_status": "inferred"}],
    "cross_phase_edges": [],
}


class TestCWEMapPipelineMainCLI(unittest.TestCase):
    def test_treevul_full_pipeline_and_ablations(self):
        self._run_fixture("treevul")

    def test_primevul_full_pipeline_and_ablations(self):
        self._run_fixture("primevul")

    def _run_fixture(self, dataset):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            data_dir.mkdir()
            taxonomy_csv = root / "view1000.csv"
            with taxonomy_csv.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=["CWE-ID", "Related Weaknesses"])
                writer.writeheader()
                writer.writerows([
                    {"CWE-ID": "664", "Related Weaknesses": ""},
                    {"CWE-ID": "706", "Related Weaknesses": "NATURE:ChildOf:CWE ID:664:VIEW ID:1000"},
                    {"CWE-ID": "22", "Related Weaknesses": "NATURE:ChildOf:CWE ID:706:VIEW ID:1000"},
                ])
            encoder_dir = root / "fixture_encoder"
            encoder_dir.mkdir()
            cache_dir = root / "cache"
            out_dir = root / "run"
            path = ["CWE-664", "CWE-706", "CWE-22"]

            def rows(prefix, projects):
                return [{"repo": project, "commit_id": f"{prefix}{i}",
                         "file_name": "src/Upload.java",
                         "REM_DIFF": "String name = request.getParameter(\"name\");",
                         "ADD_DIFF": "validatePath(name); open(name);",
                         "method_context": "void upload(String name) { if (!valid(name)) throw error(); }",
                         "path_list": path}
                        for i, project in enumerate(projects)]

            shared_repositories = [
                "https://github.com/Example/Project-A.git",
                "git@github.com:example/project-b.git",
            ]
            train_rows = rows("tr", shared_repositories)


            train_rows.append({
                "repo": "https://github.com/example/project-a", "commit_id": "tr0",
                "file_name": "src/UploadHelper.java",
                "REM_DIFF": "String raw = request.getParameter(\"raw\");",
                "ADD_DIFF": "validatePath(raw);",
                "method_context": "void helper(String raw) { validatePath(raw); }",
                "path_list": path,
            })
            payloads = {
                "train_set.json": train_rows,
                "validation_set.json": rows("va", shared_repositories),
                "test_set.json": rows("te", shared_repositories),
            }
            if dataset == "primevul":
                for month, (name, payload) in enumerate(payloads.items(), 1):
                    for record in payload:
                        record["repo"] = core.canonicalize_repository(record["repo"])
                        record["commit_id"] = hashlib.sha1(record["commit_id"].encode()).hexdigest()
                        record["commit_date"] = f"2020-{month:02d}-01T00:00:00Z"
            for name, payload in payloads.items():
                (data_dir / name).write_text(json.dumps(payload), encoding="utf-8")

            cache_extractor = engine.TripleExtractor("deepseek", "fixture-test-model", cache_dir, cache_only=True)
            for name, records in payloads.items():
                for item in core.pick_patches(records, name, None, 42, set()):
                    payload = cache_extractor._input(item)
                    sig = engine._sha([engine.TRIPLE_SCHEMA_ID, "deepseek", "fixture-test-model", payload])
                    core.json_write(cache_extractor.cache / f"{sig}.json", {**TRIPLES,
                        "_provenance": {"schema": engine.TRIPLE_SCHEMA_ID, "provider": "deepseek",
                                        "model": "fixture-test-model", "request_input_tokens": 10,
                                        "request_output_tokens": 10}})

            original_encoder = core.FrozenEncoder
            def fixture_encoder(_name, _device):
                return original_encoder("hash", "cpu")

            argv = ["cwemap_pipeline.py", "--dataset", dataset,
                    "--data-dir", str(data_dir),
                    "--out", str(out_dir), "--taxonomy-csv", str(taxonomy_csv),
                    "--encoder", str(encoder_dir), "--backend", "deepseek",
                    "--model", "fixture-test-model", "--cache-dir", str(cache_dir),
                    "--top-k", "1", "--beam", "2", "--relation-threshold", "-1.0",
                    "--search-budget", "500", "--core-depth", "1", "--max-cwe-depth", "3"]
            if dataset == "treevul":
                package_root = Path(engine.__file__).resolve().parent
                shim = root / "fixture_python"
                shim.write_text(
                    f"#!{sys.executable}\n"
                    "import os, sys, runpy\n"
                    "from pathlib import Path\n"
                    f"sys.path.insert(0, {str(package_root)!r})\n"
                    "if len(sys.argv)>1 and Path(sys.argv[1]).name in ('cwemap_pipeline.py','cwemap_component_ablation.py'):\n"
                    "    import cwemap_approach as core\n"
                    "    original=core.FrozenEncoder\n"
                    "    core.FrozenEncoder=lambda *_args, **_kwargs: original('hash','cpu')\n"
                    "    sys.argv=sys.argv[1:]\n"
                    "    runpy.run_path(sys.argv[0], run_name='__main__')\n"
                    "else:\n"
                    "    os.execv(sys.executable,[sys.executable,*sys.argv[1:]])\n",
                    encoding="utf-8")
                shim.chmod(0o755)
                environment = {**os.environ, "PYTHON": str(shim), "DATASET": dataset,
                               "DATA_DIR": str(data_dir), "TAXONOMY_CSV": str(taxonomy_csv),
                               "ENCODER": str(encoder_dir), "ANNOTATION_CACHE": str(cache_dir),
                               "OUT_DIR": str(out_dir), "BACKEND": "deepseek", "MODEL": "fixture-test-model",
                               "ALLOW_API": "0", "TOP_K": "1", "BEAM": "2", "RELATION_THRESHOLD": "-1.0",
                               "SEARCH_BUDGET": "500", "SEED": "42"}
                for name in ("TRAIN_SIZE", "VAL_SIZE", "TEST_SIZE", "CWE_MAP_CONFIG",
                             "INPUT_PRICE_PER_MILLION", "OUTPUT_PRICE_PER_MILLION"):
                    environment.pop(name, None)
                completed = subprocess.run(["bash", str(package_root / "experiments/treevul/run.sh")],
                                           cwd=package_root, env=environment, capture_output=True, text=True)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertTrue((out_dir / "test_metrics_recomputed.json").is_file())
                self.assertTrue((out_dir / "console.log").is_file())
            else:
                with patch.object(sys, "argv", argv), \
                     patch.object(engine.core, "FrozenEncoder", side_effect=fixture_encoder):
                    engine.main()

            for artifact in ("run_config.json", "validation_predictions.json",
                             "test_predictions.json", "validation_metrics.json",
                             "test_metrics.json", "metrics.json", "manifest.json",
                             "taxonomy_path_validation.json", "split_integrity_audit.json", "benchmark_manifest.json"):
                self.assertTrue((out_dir / artifact).is_file(), artifact)
            test_rows = json.loads((out_dir / "test_predictions.json").read_text())
            self.assertEqual(len(test_rows), 2)
            run_config = json.loads((out_dir / "run_config.json").read_text())
            self.assertIn(run_config["selected_nerp_lambda"], [0,.25,.5,.75,1])
            self.assertEqual(len(run_config["selected_htr_weights"]), 2)
            self.assertEqual(len(run_config["selected_confidence_weights"]), 3)
            self.assertEqual(len(run_config["split_keys"]["train"]), 2)
            self.assertEqual(len(run_config["split_keys"]["validation"]), 2)
            self.assertEqual(len(run_config["split_keys"]["test"]), 2)
            split_audit = run_config["split_integrity_audit"]
            self.assertFalse(split_audit["repository_disjoint_required"])
            self.assertEqual(split_audit["repository_overlap"]["train_validation"]["count"], 2)
            self.assertEqual(split_audit["repository_overlap"]["train_test"]["count"], 2)
            self.assertEqual(run_config["dataset"], dataset)
            self.assertEqual(run_config["dataset_split_policy"]["ratio"], "8:1:1" if dataset == "treevul" else "80:10:10")
            self.assertIn("split_integrity.py", run_config["source_sha256"])
            self.assertEqual(run_config["reference_filter_audit"]["training_reference_records_removed"], 0)
            self.assertTrue(all(row["ground_truth"] == path for row in test_rows))
            self.assertTrue(all(row["prediction"] == path for row in test_rows))
            for row in test_rows:
                self.assertEqual(row["confidence_components"]["candidate_separation"], 0.0)
                self.assertEqual(row["confidence_components"]["phase_coverage"], 1.0)
                self.assertTrue(all(-1 <= e["nerp_score"] <= 1 for e in row["evidence"]))
                self.assertTrue(all(e["nerp_detail"]["lambda"] == run_config["selected_nerp_lambda"] for e in row["evidence"]))
            raw_test = json.loads((out_dir / "test_predictions_raw.json").read_text())
            self.assertTrue(all("ground_truth" not in row for row in raw_test))


            import cwemap_component_ablation as ablation
            ablation_out = root / "ablations"
            ablation_argv = ["cwemap_component_ablation.py", "--base-run-dir", str(out_dir),
                             "--data-dir", str(data_dir), "--taxonomy-csv", str(taxonomy_csv),
                             "--encoder", str(encoder_dir), "--out", str(ablation_out)]
            if dataset == "treevul":
                completed = subprocess.run(
                    ["bash", str(package_root / "experiments/ablations/run_treevul.sh")],
                    cwd=package_root, env={**environment, "BASE_RUN_DIR": str(out_dir),
                                          "OUT_DIR": str(ablation_out)},
                    capture_output=True, text=True)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                for variant in ("without_pvr", "without_sea", "without_htr"):
                    self.assertTrue((ablation_out / variant / "test_metrics_recomputed.json").is_file())
            else:
                with patch.object(sys, "argv", ablation_argv), \
                     patch.object(ablation.core, "FrozenEncoder", side_effect=fixture_encoder):
                    ablation.main()
            self.assertTrue((ablation_out / "ablation_manifest.json").is_file())
            summary = json.loads((ablation_out / "ablation_summary.json").read_text())
            self.assertEqual(set(summary["variants"]), {"without_pvr", "without_sea", "without_htr"})
            self.assertFalse(summary["split_integrity_audit"]["repository_disjoint_required"])
            ablation_manifest = json.loads((ablation_out / "ablation_manifest.json").read_text())
            self.assertEqual(ablation_manifest["dataset"], dataset)
            self.assertEqual(ablation_manifest["reference_filter_audit"]["training_reference_records_removed"], 0)
            for variant in ("without_pvr", "without_sea", "without_htr"):
                self.assertTrue((ablation_out / variant / "test_predictions.json").is_file())
                variant_config = json.loads((ablation_out / variant / "variant_config.json").read_text())
                self.assertTrue(variant_config["pgc_unchanged"])


if __name__ == "__main__":
    unittest.main()

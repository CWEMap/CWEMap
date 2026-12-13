import csv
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


class FixtureExtractor:
    def __init__(self, *args, **kwargs):
        self.calls = 0
        self.cached = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.cache_input_tokens = 0
        self.cache_output_tokens = 0
        self.cache_entries = []
        self.triples = TRIPLES

    def extract(self, patch):
        self.cached += 1
        return {**self.triples, "_provenance": {"cache_file": f"fixture://{patch.key}"}}

    def usage_snapshot(self):
        return {"live_input_tokens": self.input_tokens,
                "live_output_tokens": self.output_tokens,
                "unique_cache_generation_input_tokens": self.cache_input_tokens,
                "unique_cache_generation_output_tokens": self.cache_output_tokens,
                "cache_hits": self.cached, "api_calls": self.calls}


class TestCWEMapPipelineMainCLI(unittest.TestCase):
    def test_full_main_cli_runs_end_to_end_with_local_fixture_inputs(self):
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
            # A second changed-file/function row for the same commit is grouped
            # into the same commit-level prediction target.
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
            for name, payload in payloads.items():
                (data_dir / name).write_text(json.dumps(payload), encoding="utf-8")

            original_encoder = core.FrozenEncoder
            def fixture_encoder(_name, _device):
                return original_encoder("hash", "cpu")

            argv = ["cwemap_pipeline.py", "--dataset", "treevul",
                    "--data-dir", str(data_dir),
                    "--out", str(out_dir), "--taxonomy-csv", str(taxonomy_csv),
                    "--encoder", str(encoder_dir), "--backend", "deepseek",
                    "--model", "fixture-test-model", "--cache-dir", str(cache_dir),
                    "--top-k", "1", "--beam", "2", "--relation-threshold", "-1.0",
                    "--search-budget", "500", "--core-depth", "1", "--max-cwe-depth", "3"]
            with patch.object(sys, "argv", argv), \
                 patch.object(engine.core, "FrozenEncoder", side_effect=fixture_encoder), \
                 patch.object(engine, "TripleExtractor", FixtureExtractor):
                engine.main()

            for artifact in ("run_config.json", "validation_predictions.json",
                             "test_predictions.json", "validation_metrics.json",
                             "test_metrics.json", "metrics.json", "manifest.json",
                             "taxonomy_path_validation.json", "split_integrity_audit.json"):
                self.assertTrue((out_dir / artifact).is_file(), artifact)
            test_rows = json.loads((out_dir / "test_predictions.json").read_text())
            self.assertEqual(len(test_rows), 2)
            run_config = json.loads((out_dir / "run_config.json").read_text())
            self.assertEqual(len(run_config["split_keys"]["train"]), 2)
            self.assertEqual(len(run_config["split_keys"]["validation"]), 2)
            self.assertEqual(len(run_config["split_keys"]["test"]), 2)
            split_audit = run_config["split_integrity_audit"]
            self.assertFalse(split_audit["repository_disjoint_required"])
            self.assertEqual(split_audit["repository_overlap"]["train_validation"]["count"], 2)
            self.assertEqual(split_audit["repository_overlap"]["train_test"]["count"], 2)
            self.assertEqual(run_config["dataset"], "treevul")
            self.assertEqual(run_config["dataset_split_policy"]["ratio"], "8:1:1")
            self.assertIn("split_integrity.py", run_config["source_sha256"])
            self.assertEqual(run_config["reference_filter_audit"]["training_reference_records_removed"], 0)
            self.assertTrue(all(row["ground_truth"] == path for row in test_rows))
            self.assertTrue(all(row["prediction"] == path for row in test_rows))
            raw_test = json.loads((out_dir / "test_predictions_raw.json").read_text())
            self.assertTrue(all("ground_truth" not in row for row in raw_test))

            # Run the standalone component-ablation entry point against the
            # completed full run, reusing the exact data/taxonomy/encoder hashes.
            import cwemap_component_ablation as ablation
            ablation_out = root / "ablations"
            ablation_argv = ["cwemap_component_ablation.py", "--base-run-dir", str(out_dir),
                             "--data-dir", str(data_dir), "--taxonomy-csv", str(taxonomy_csv),
                             "--encoder", str(encoder_dir), "--out", str(ablation_out)]
            with patch.object(sys, "argv", ablation_argv), \
                 patch.object(ablation.core, "FrozenEncoder", side_effect=fixture_encoder), \
                 patch.object(ablation.engine, "TripleExtractor", FixtureExtractor):
                ablation.main()
            self.assertTrue((ablation_out / "ablation_manifest.json").is_file())
            summary = json.loads((ablation_out / "ablation_summary.json").read_text())
            self.assertEqual(set(summary["variants"]), {"without_pvr", "without_sea", "without_htr"})
            self.assertFalse(summary["split_integrity_audit"]["repository_disjoint_required"])
            ablation_manifest = json.loads((ablation_out / "ablation_manifest.json").read_text())
            self.assertEqual(ablation_manifest["dataset"], "treevul")
            self.assertEqual(ablation_manifest["reference_filter_audit"]["training_reference_records_removed"], 0)
            for variant in ("without_pvr", "without_sea", "without_htr"):
                self.assertTrue((ablation_out / variant / "test_predictions.json").is_file())
                variant_config = json.loads((ablation_out / variant / "variant_config.json").read_text())
                self.assertTrue(variant_config["pgc_unchanged"])


if __name__ == "__main__":
    unittest.main()

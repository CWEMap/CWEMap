import tempfile
import unittest
from pathlib import Path

from reproducibility import sha256_file, describe_path
import cwemap_approach


class ReproducibilityUtilityTests(unittest.TestCase):
    def test_main_integrates_provenance_without_algorithm_replacement(self):
        import inspect
        import cwemap_pipeline
        source = inspect.getsource(cwemap_pipeline.main)
        self.assertIn("benchmark_manifest.json", source)
        self.assertIn("source_sha256", source)
        self.assertIn("prepare_partition_rows", source)

    def test_sha256_file_is_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.txt"
            path.write_text("cwemap reproducibility\n", encoding="utf-8")
            self.assertEqual(sha256_file(path), sha256_file(path))
            self.assertEqual(len(sha256_file(path)), 64)

    def test_describe_file_contains_hash_and_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.json"
            path.write_text("{}", encoding="utf-8")
            record = describe_path(path)
            self.assertTrue(record["exists"])
            self.assertEqual(record["size_bytes"], 2)
            self.assertEqual(len(record["sha256"]), 64)

    def test_missing_path_is_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = describe_path(Path(tmp) / "missing")
            self.assertFalse(record["exists"])
            self.assertIsNone(record["resolved"])


if __name__ == "__main__":
    unittest.main()

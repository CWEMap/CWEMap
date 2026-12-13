import tempfile
import unittest
from pathlib import Path

from reproducibility import sha256_file, describe_path
import cwemap_approach


class ReproducibilityUtilityTests(unittest.TestCase):
    def test_production_source_digest_is_embedded(self):
        digest = cwemap_approach.UPSTREAM_PRODUCTION_SOURCE_SHA256
        self.assertEqual(len(digest), 64)
        self.assertTrue(all(ch in "0123456789abcdef" for ch in digest))

    def test_main_integrates_provenance_without_algorithm_replacement(self):
        import inspect
        source = inspect.getsource(cwemap_approach.main_v46)
        self.assertIn("configure_determinism(args.seed)", source)
        self.assertIn("write_preflight_manifest(", source)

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

import json
import tempfile
import unittest
from pathlib import Path

from tools.inspect_split_sizes import read_split


class SplitInspectorTests(unittest.TestCase):
    def test_counts_multiple_function_file_rows_as_one_commit(self):
        rows = [
            {"repo": "project-a", "commit_id": "abc", "file_name": "A.java",
             "path_list": ["CWE-664", "CWE-706"]},
            {"repo": "project-a", "commit_id": "abc", "file_name": "B.java",
             "path_list": ["CWE-664", "CWE-706"]},
            {"repo": "project-b", "commit_id": "def", "file_name": "C.java",
             "path_list": ["CWE-664", "CWE-707"]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "train_set.json"
            path.write_text(json.dumps(rows), encoding="utf-8")
            result = read_split(path)
        self.assertEqual(result["records"], 3)
        self.assertEqual(result["unique_commit_keys"], 2)
        self.assertEqual(result["repositories"], 2)
        self.assertEqual(result["unique_labelled_commit_targets"], 2)
        self.assertEqual(result["additional_file_function_rows_grouped"], 1)


if __name__ == "__main__":
    unittest.main()

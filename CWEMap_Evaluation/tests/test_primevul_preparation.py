import unittest

import cwemap_approach as core
from tools.prepare_primevul import prepare, exact_commit_reference


class TaxonomyFixture:
    children = {core.ROOT: ["CWE-664"], "CWE-664": ["CWE-706"], "CWE-706": ["CWE-22"]}


class PrimeVulPreparationTests(unittest.TestCase):
    def test_exact_references_are_required_and_partitions_preserved(self):
        repo = "https://github.com/example/project"
        path = ["CWE-664", "CWE-706", "CWE-22"]
        def record(sha, cve, date):
            return {"repo": repo, "commit_id": sha * 40, "cve_id": cve, "commit_date": date,
                    "file_name": "example.java", "REM_DIFF": "open(input);",
                    "ADD_DIFF": "validate(input);", "path_list": path}
        raw = {"train": [record("a", "CVE-2020-1000", "2020-01-01")],
               "validation": [record("b", "CVE-2021-1000", "2021-01-01")],
               "test": [record("c", "CVE-2022-1000", "2022-01-01"),
                        record("d", "CVE-2022-1001", "2022-01-02")]}
        advisories = [{"commit_url": repo + "/commit/" + sha * 40, "cve_id": cve, "path_list": path}
                      for sha, cve in (("a", "CVE-2020-1000"), ("b", "CVE-2021-1000"), ("c", "CVE-2022-1000"))]
        advisories.append({"commit_url": repo + "/commit/dddd", "cve_id": "CVE-2022-1001", "path_list": path})
        output, audit = prepare(raw, advisories, TaxonomyFixture())
        self.assertEqual([len(output[name]) for name in ("train", "validation", "test")], [1, 1, 1])
        self.assertEqual(output["test"][0]["commit_id"], "c" * 40)
        self.assertEqual(audit["partition_audit"]["chronology_validation"]["status"], "verified")
        self.assertIsNone(exact_commit_reference(repo + "/commit/dddd"))
        self.assertEqual(audit["groups"]["test"]["excluded"][repo + "::" + "d"*40],
                         "unverified_or_inconsistent_advisory_path")


if __name__ == "__main__":
    unittest.main()

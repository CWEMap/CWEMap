#!/usr/bin/env python3
"""Inspect CWEMap split record counts, distinct commit keys and overlap risks."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from collections import defaultdict
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cwemap_approach as core


SPLITS = ("train", "validation", "test")
FILES = {"train": "train_set.json", "validation": "validation_set.json", "test": "test_set.json"}


def read_split(path: Path):
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError(f"{path}: expected a JSON array of records")
    rows = []
    missing = []
    for index, row in enumerate(payload):
        if not isinstance(row, dict):
            raise ValueError(f"{path}: record {index} is not a JSON object")
        repo = str(row.get("repo", "")).strip()
        commit = str(row.get("commit_id", "")).strip().lower()
        if not repo or not commit:
            missing.append(index)
        rows.append((repo, commit))
    if missing:
        raise ValueError(f"{path}: missing repo/commit_id in records {missing[:10]}")
    keys = {(repo, commit) for repo, commit in rows}
    repos = {repo for repo, _ in rows}
    shas = {commit for _, commit in rows}
    labels_by_commit = defaultdict(set)
    for row in payload:
        key = (str(row.get("repo", "")).strip(),
               str(row.get("commit_id", "")).strip().lower())
        label = core.cwe_path(row)
        if all(key) and label:
            labels_by_commit[key].add(tuple(label))
    valid_labelled = sum(1 for labels in labels_by_commit.values() if len(labels) == 1)
    conflicting = sum(1 for labels in labels_by_commit.values() if len(labels) > 1)
    return {"records": len(rows), "unique_commit_keys": len(keys),
            "unique_labelled_commit_targets": valid_labelled,
            "conflicting_label_commits": conflicting,
            "repositories": len(repos), "additional_file_function_rows_grouped": len(rows)-len(keys),
            "rows": rows, "keys": keys, "repos": repos, "shas": shas}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("data_dir", type=Path)
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()
    data = {name: read_split(args.data_dir / FILES[name]) for name in SPLITS}
    project_overlap = {
        "train_validation": sorted(data["train"]["repos"] & data["validation"]["repos"]),
        "train_test": sorted(data["train"]["repos"] & data["test"]["repos"]),
        "validation_test": sorted(data["validation"]["repos"] & data["test"]["repos"]),
    }
    sha_overlap = {
        "train_validation": sorted(data["train"]["shas"] & data["validation"]["shas"]),
        "train_test": sorted(data["train"]["shas"] & data["test"]["shas"]),
        "validation_test": sorted(data["validation"]["shas"] & data["test"]["shas"]),
    }
    report = {
        "splits": {name: {k: v for k, v in data[name].items()
                          if k not in {"rows", "keys", "repos", "shas"}}
                   for name in SPLITS},
        "project_overlap": project_overlap,
        "commit_sha_overlap": sha_overlap,
        "interpretation": {
            "project_overlap": "must be empty for the project-disjoint evaluation",
            "validation_test_sha_overlap": "must be empty",
            "training_validation_or_test_sha_overlap":
                "training rows are removed by the pipeline before retrieval corpus construction",
            "duplicate_rows": "multiple file/function records per commit are grouped by repo and commit_id",
            "valid_target_count": "one CWE-path target per commit with exactly one consistent path; unlabelled and conflicting-path commits are excluded",
        },
    }
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print("Split            Raw rows   Unique commits   Valid CWE targets   Repositories   Extra file/function rows")
        for name in SPLITS:
            row = report["splits"][name]
            print(f"{name:16} {row['records']:9d} {row['unique_commit_keys']:16d} "
                  f"{row['unique_labelled_commit_targets']:19d} {row['repositories']:14d} "
                  f"{row['additional_file_function_rows_grouped']:15d}")
        print("\nProject overlap counts:")
        for name, values in project_overlap.items():
            print(f"  {name}: {len(values)}")
        print("Commit-SHA overlap counts:")
        for name, values in sha_overlap.items():
            print(f"  {name}: {len(values)}")
    if any(project_overlap.values()) or sha_overlap["validation_test"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

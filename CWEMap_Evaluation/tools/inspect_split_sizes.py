#!/usr/bin/env python3
"""Inspect original CWEMap partitions, commit grouping, and repository overlap."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import cwemap_approach as core
from split_integrity import audit_split_integrity, filter_training_references_by_sha


def read_split(path: Path, dataset: str = "treevul"):
    rows = core.read_rows(path)
    # Reuse the central audit implementation for canonical repository/commit
    # identity and PrimeVul full-SHA validation.
    audit = audit_split_integrity(
        {"train": rows, "validation": [], "test": []},
        dataset,
        strict=False,
    )
    # The split-local audit above is sufficient for record/commit/repository
    # counts; remove the artificial empty partition overlap entries.
    stats = audit["record_counts"]["train"]
    unique_keys = audit["commit_identity_counts"]["train"]
    repositories = audit["repository_counts"]["train"]
    grouped = audit["additional_file_function_records_grouped"]["train"]
    labels_by_commit = {}
    for row in rows:
        key = (core.canonicalize_repository(row.get("repo")),
               core.normalize_commit_id(row.get("commit_id")))
        label = core.cwe_path(row)
        if all(key) and label:
            labels_by_commit.setdefault(key, set()).add(tuple(label))
    valid_labelled = sum(1 for labels in labels_by_commit.values() if len(labels) == 1)
    conflicting = sum(1 for labels in labels_by_commit.values() if len(labels) > 1)
    return {
        "records": stats,
        "unique_commit_keys": unique_keys,
        "unique_labelled_commit_targets": valid_labelled,
        "conflicting_label_commits": conflicting,
        "repositories": repositories,
        "additional_file_function_rows_grouped": grouped,
        "keys": {
            (core.canonicalize_repository(row.get("repo")),
             core.normalize_commit_id(row.get("commit_id")))
            for row in rows
        },
        "repos": {core.canonicalize_repository(row.get("repo")) for row in rows},
        "shas": {core.normalize_commit_id(row.get("commit_id")) for row in rows},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("data_dir", type=Path)
    ap.add_argument("--dataset", choices=["treevul", "primevul"], required=True)
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()

    try:
        data = {
            "train": read_split(args.data_dir / "train_set.json", args.dataset),
            "validation": read_split(args.data_dir / "validation_set.json", args.dataset),
            "test": read_split(args.data_dir / "test_set.json", args.dataset),
        }
        raw_train_rows = core.read_rows(args.data_dir / "train_set.json")
        raw_validation_rows = core.read_rows(args.data_dir / "validation_set.json")
        raw_test_rows = core.read_rows(args.data_dir / "test_set.json")
        audit = audit_split_integrity(
            {
                "train": raw_train_rows,
                "validation": raw_validation_rows,
                "test": raw_test_rows,
            },
            args.dataset,
            strict=False,
        )
        _filtered_train, reference_filter_audit = filter_training_references_by_sha(
            raw_train_rows, raw_validation_rows, raw_test_rows
        )
    except Exception as exc:
        print(f"SPLIT INSPECTION FAILED: {exc}", file=sys.stderr)
        return 2

    report = {
        "dataset": args.dataset,
        "splits": {
            name: {key: value for key, value in data[name].items()
                   if key not in {"keys", "repos", "shas"}}
            for name in ("train", "validation", "test")
        },
        "repository_overlap": audit["repository_overlap"],
        "commit_identity_overlap": audit["commit_identity_overlap"],
        "same_sha_different_repository_cross_split": audit[
            "same_sha_different_repository_cross_split"
        ],
        "chronology_validation": audit["chronology_validation"],
        "reference_filter_audit": reference_filter_audit,
        "policy": audit["policy"],
        "interpretation": {
            "repository_overlap": (
                "reported descriptively; repository-disjoint splitting is not required"
            ),
            "commit_identity_overlap": (
                "must be empty; a canonical repository/commit identity must remain "
                "within one partition"
            ),
            "duplicate_rows": (
                "multiple file/function records with the same canonical repository "
                "and commit ID are grouped into one commit-level target"
            ),
            "valid_target_count": (
                "one CWE-path target per commit with exactly one consistent path; "
                "unlabelled and conflicting-path commits are excluded"
            ),
        },
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print("Split            Raw rows   Unique commits   Valid CWE targets   Repositories   Extra file/function rows")
        for name in ("train", "validation", "test"):
            row = report["splits"][name]
            print(f"{name:16} {row['records']:9d} {row['unique_commit_keys']:16d} "
                  f"{row['unique_labelled_commit_targets']:19d} {row['repositories']:14d} "
                  f"{row['additional_file_function_rows_grouped']:15d}")
        print("\nRepository overlap (reported, not an error):")
        for name, values in audit["repository_overlap"].items():
            print(f"  {name}: {values['count']}")
        print("Canonical commit-identity overlap (must be zero):")
        for name, values in audit["commit_identity_overlap"].items():
            print(f"  {name}: {values['count']}")
        for name, values in audit["same_sha_different_repository_cross_split"].items():
            print(f"  Same SHA under different repositories, {name}: {values['count']}")
        print(f"PrimeVul chronology check: {audit['chronology_validation']['status']}")
        print("Training reference SHA filter: "
              f"removed {reference_filter_audit['training_reference_records_removed']} records "
              f"across {reference_filter_audit['training_commit_shas_removed']} commit IDs")

    return 0 if audit["commit_identity_disjoint"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Independently recompute CWEMap variable-depth metrics from saved predictions."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

import numpy as np
from sklearn.metrics import accuracy_score, f1_score, matthews_corrcoef


def calculate(records: list[dict]) -> dict:
    if not records:
        raise ValueError("Prediction file is empty")
    keys = [r.get("key") for r in records]
    if any(not k for k in keys) or len(set(keys)) != len(keys):
        raise ValueError("Each prediction must have a unique non-empty key")
    normalized = []
    for row in records:
        gold = row.get("ground_truth_path", row.get("ground_truth"))
        pred = row.get("path", row.get("prediction"))
        if not isinstance(gold, list) or not isinstance(pred, list):
            raise ValueError(
                "Each prediction record must contain list-valued ground_truth_path/ground_truth "
                "and path/prediction fields"
            )
        normalized.append({"key": row["key"], "gold": gold, "pred": pred})
    max_depth = max(len(row["gold"]) for row in normalized)
    if max_depth == 0:
        raise ValueError("Ground-truth CWE paths must contain at least one node")
    result = {}
    for depth in range(1, max_depth + 1):
        pairs = [(row["gold"][depth - 1],
                  row["pred"][depth - 1] if len(row["pred"]) >= depth else "__ABSTAIN__")
                 for row in normalized if len(row["gold"]) >= depth]
        gold = [x[0] for x in pairs]
        pred = [x[1] for x in pairs]
        result[f"depth_{depth}"] = {
            "n": len(gold),
            "weighted_f1": float(f1_score(gold, pred, average="weighted", zero_division=0)),
            "macro_f1": float(f1_score(gold, pred, average="macro", zero_division=0)),
            "mcc": float(matthews_corrcoef(gold, pred)) if gold else 0.0,
            "accuracy": float(accuracy_score(gold, pred)),
        }
    prefix = []
    exact = []
    for r in normalized:
        gold = tuple(r["gold"])
        pred = tuple(r["pred"])
        matched = 0
        for g, p in zip(gold, pred):
            if g != p:
                break
            matched += 1
        prefix.append(matched / max(1, len(gold)))
        exact.append(pred == gold)
    result.update({
        "path_fraction_pf": float(np.mean(prefix)),
        "path_exact_accuracy": float(np.mean(exact)),
        "abstention_rate": float(np.mean([not r["pred"] for r in normalized])),
        "evaluated_max_depth": max_depth,
        "path_fraction_definition": "mean_correct_contiguous_prefix_length_over_gold_path_length",
        "n": len(records),
    })
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("predictions", type=Path, help="test_predictions_with_ground_truth.json")
    ap.add_argument("--compare", type=Path, help="Optional metrics.json to compare against")
    ap.add_argument("--out", type=Path, help="Optional output JSON")
    args = ap.parse_args()
    records = json.loads(args.predictions.read_text(encoding="utf-8"))
    metrics = calculate(records)
    if args.compare:
        stored = json.loads(args.compare.read_text(encoding="utf-8"))
        if "test_metrics" in stored:
            stored = stored["test_metrics"]
        elif "test" in stored:
            stored = stored["test"]
        errors = []
        for key, value in metrics.items():
            if key == "n":
                continue
            if key not in stored:
                errors.append(f"Missing metric: {key}")
            elif isinstance(value, (int, float)) and abs(float(stored[key]) - float(value)) > 1e-10:
                errors.append(f"{key}: stored={stored[key]} recomputed={value}")
            elif not isinstance(value, (int, float)) and stored[key] != value:
                errors.append(f"{key}: stored={stored[key]} recomputed={value}")
        if errors:
            print("METRIC VERIFICATION FAILED:\n" + "\n".join(errors), file=sys.stderr)
            return 2
        print("METRIC VERIFICATION PASSED: independently recomputed metrics match.")
    payload = json.dumps(metrics, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(payload, encoding="utf-8")
    print(payload)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

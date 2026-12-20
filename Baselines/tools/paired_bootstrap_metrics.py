from __future__ import annotations
import argparse
import json
import random
from pathlib import Path
import numpy as np
from sklearn.metrics import f1_score, matthews_corrcoef


def load_predictions(path: Path):
    obj = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(obj, dict):
        obj = obj.get("predictions", obj.get("items", []))
    if not isinstance(obj, list):
        raise ValueError(f"{path}: expected a JSON array of predictions")
    rows = {}
    for row in obj:
        key = str(row.get("key", row.get("commit_key", "")))
        if not key or key in rows:
            raise ValueError(f"{path}: missing or duplicate prediction key {key!r}")
        gold = tuple(row.get("ground_truth", row.get("true_path", row.get("gold_path", []))))
        pred = tuple(row.get("prediction", row.get("pred_path", row.get("path", []))))
        if not gold:
            raise ValueError(f"{path}: empty ground-truth path for {key}")
        rows[key] = {"gold": gold, "pred": pred}
    return rows


def metric_vector(rows, indices, depth=3):
    gold, pred, exact, pf = [], [], [], []
    for key in indices:
        row = rows[key]
        g, p = row["gold"], row["pred"]
        if len(g) >= depth:
            gold.append(g[depth - 1])
            pred.append(p[depth - 1] if len(p) >= depth else "__ABSTAIN__")
        exact.append(float(p == g))
        prefix = 0
        for a, b in zip(g, p):
            if a != b:
                break
            prefix += 1
        pf.append(prefix / max(1, len(g)))
    if not gold:
        return {"weighted_f1": 0.0, "macro_f1": 0.0, "mcc": 0.0,
                "path_exact_accuracy": float(np.mean(exact)), "PF": float(np.mean(pf))}
    return {"weighted_f1": float(f1_score(gold, pred, average="weighted", zero_division=0)),
            "macro_f1": float(f1_score(gold, pred, average="macro", zero_division=0)),
            "mcc": float(matthews_corrcoef(gold, pred)) if len(set(gold)) > 1 and len(set(pred)) > 1 else 0.0,
            "path_exact_accuracy": float(np.mean(exact)), "PF": float(np.mean(pf))}


def paired_bootstrap(proposed, baseline, rounds=1000, seed=42, depth=3):
    keys = sorted(proposed)
    if not keys:
        raise ValueError("Prediction files contain no rows")
    if keys != sorted(baseline):
        raise ValueError("proposed and baseline prediction keys differ")
    for key in keys:
        if proposed[key]["gold"] != baseline[key]["gold"]:
            raise ValueError(f"ground-truth mismatch for {key}")
    rng = random.Random(seed)
    n = len(keys)
    observed_p = metric_vector(proposed, keys, depth)
    observed_b = metric_vector(baseline, keys, depth)
    diffs = {name: [] for name in observed_p}
    for _ in range(rounds):
        sample = [keys[rng.randrange(n)] for _ in range(n)]
        mp = metric_vector(proposed, sample, depth)
        mb = metric_vector(baseline, sample, depth)
        for name in diffs:
            diffs[name].append(mp[name] - mb[name])
    return {"n": n, "rounds": rounds, "seed": seed, "depth": depth,
            "proposed": observed_p, "baseline": observed_b,
            "differences": {name: {"observed": observed_p[name] - observed_b[name],
                "bootstrap_mean": float(np.mean(values)),
                "ci95_percentile": [float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))],
                "positive_fraction": float(np.mean(np.asarray(values) > 0))}
                for name, values in diffs.items()}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proposed", type=Path, required=True)
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--rounds", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--depth", type=int, default=3)
    args = ap.parse_args()
    if args.rounds <= 0 or args.depth <= 0:
        ap.error("rounds and depth must be positive")
    result = paired_bootstrap(load_predictions(args.proposed), load_predictions(args.baseline),
                              args.rounds, args.seed, args.depth)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

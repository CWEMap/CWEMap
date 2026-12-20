                      
import argparse, csv, hashlib, json, math, os, random, re, sys, time
from collections import Counter, defaultdict, deque
from pathlib import Path

ROOT = "__ROOT__"
_CWE_RE = re.compile(r"^CWE-\d+$", re.I)
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
_VIEW1000_CHILD = re.compile(r"NATURE:ChildOf:CWE ID:(\d+):VIEW ID:1000(?::|\b)", re.I)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _code_join(value):
    if isinstance(value, list):
        return "\n".join(str(x) for x in value if x is not None)
    return str(value or "")


def _path_is_valid(path, children):
    if len(path) != 3:
        return False
    parent = ROOT
    for child in path:
        if child not in children.get(parent, set()):
            return False
        parent = child
    return True


def _load_protocol(data_dir, dataset, taxonomy_csv, run_config_path=None, benchmark_manifest=None):
    from patch_input import Taxonomy, pick_patches, read_rows, scrub
    from split_integrity import prepare_partition_rows, commit_key
    import difflib
    data_dir = Path(data_dir)
    split_paths = {name: data_dir / f"{name}_set.json" for name in ("train", "validation", "test")}
    raw = {name: read_rows(path) for name, path in split_paths.items()}
    eligible, audit, reference_filter = prepare_partition_rows(raw, dataset)
    taxonomy = Taxonomy([], taxonomy_csv=Path(taxonomy_csv))
    children = {key: set(values) for key, values in taxonomy.children.items()}
    tax_meta = {"taxonomy_sha256": _sha256_file(taxonomy_csv), "source": "MITRE_CWE_CSV_VIEW_1000",
                "node_count": taxonomy.csv_node_count, "edge_count": taxonomy.csv_edge_count}
    hashes = {path.name: _sha256_file(path) for path in split_paths.values()}
    stats = {}
    pool = {}
    for name, rows in eligible.items():
        stats[name] = {}
        pool[name] = {p.key: p for p in pick_patches(rows, name, None, 42, set(),
                    required_depth=3, taxonomy=taxonomy, audit=stats[name])}
    if run_config_path and not benchmark_manifest:
        sibling = Path(run_config_path).with_name("benchmark_manifest.json")
        if sibling.is_file():
            benchmark_manifest = sibling
    manifest = None
    run_cfg = None
    if run_config_path:
        run_cfg = json.loads(Path(run_config_path).read_text(encoding="utf-8"))
    if benchmark_manifest:
        manifest = json.loads(Path(benchmark_manifest).read_text(encoding="utf-8"))
        if manifest.get("depth") != 3:
            raise ValueError("Benchmark manifest must use depth three")
    for cfg in (run_cfg, manifest):
        if cfg is None:
            continue
        if cfg.get("dataset") != dataset or cfg.get("input_sha256") != hashes:
            raise ValueError("Dataset or partition checksum mismatch with CWEMap")
        if cfg.get("taxonomy_csv_sha256") != tax_meta["taxonomy_sha256"]:
            raise ValueError("Taxonomy checksum mismatch with CWEMap")
    selected = {}
    for name, patches in pool.items():
        if manifest is not None:
            entries = manifest.get("splits", {}).get(name)
            if not isinstance(entries, list) or not entries:
                raise ValueError(f"Missing {name} manifest entries")
            keys = [entry["key"] for entry in entries]
            for entry in entries:
                if entry["key"] not in patches or list(patches[entry["key"]].label) != entry["ground_truth"]:
                    raise ValueError(f"Benchmark commit or ground truth mismatch: {entry['key']}")
        elif run_cfg is not None:
            keys = run_cfg.get("split_keys", {}).get(name)
        else:
            keys = sorted(patches)
        if not isinstance(keys, list) or not keys or len(set(keys)) != len(keys) or set(keys) - patches.keys():
            raise ValueError(f"Invalid, empty or unreconstructable {name} commit selection")
        if run_cfg is not None and keys != run_cfg.get("split_keys", {}).get(name):
            raise ValueError(f"Run configuration and benchmark manifest disagree for {name}")
        selected[name] = [patches[key] for key in keys]
    result = {}
    for name, patches in selected.items():
        aux = defaultdict(lambda: {"messages": [], "descriptions": [], "source_rows": 0})
        selected_keys = {p.key for p in patches}
        for row in eligible[name]:
            key = commit_key(row.get("repo"), row.get("commit_id"))
            if key not in selected_keys:
                continue
            record = aux[key]
            record["source_rows"] += 1
            for fields, target in ((("msg", "commit_message", "message", "subject", "commit_msg"), "messages"),
                                  (("vulnerability_description", "bug_description", "description", "cve_description", "issue_description", "bug_report", "summary"), "descriptions")):
                value = next((_code_join(row.get(f)).strip() for f in fields if _code_join(row.get(f)).strip()), "")
                if value and value not in record[target]:
                    record[target].append(value)
        values = []
        for patch in patches:
            files = [{k: scrub(str(item.get(k, ""))) for k in ("file_name", "before", "after", "method_context")} for item in patch.file_records()]
            prompt_files = []
            for item in patch.analysis_file_records("prompt"):
                file = {k: scrub(str(item.get(k, ""))) for k in ("file_name", "before", "after", "method_context")}
                file["patch_diff"] = "\n".join(difflib.unified_diff(file["before"].splitlines(), file["after"].splitlines(),
                    fromfile=file["file_name"], tofile=file["file_name"], lineterm=""))
                prompt_files.append(file)
            transitions = [f"FILE {f['file_name']} REMOVED {f['before']} ADDED {f['after']}" for f in files]
            removed = [f"FILE {f['file_name']}\n{f['before']}" for f in files if f["before"].strip()]
            added = [f"FILE {f['file_name']}\n{f['after']}" for f in files if f["after"].strip()]
            item = aux[patch.key]
            values.append({"example_id": patch.key, "commit_key": patch.key, "repo": patch.repo,
                "commit_sha": patch.commit_id, "true_path": list(patch.label), "true_cwe": patch.label[-1],
                "files": files, "input_patch": json.dumps(prompt_files, ensure_ascii=False),
                "treevul_input": "\nDIFF_HUNK\n".join(transitions), "removed_code": "\n\n".join(removed),
                "added_code": "\n\n".join(added), "commit_message": scrub("\n\n".join(item["messages"])),
                "vulnerability_description": scrub("\n\n".join(item["descriptions"])),
                "source_rows": item["source_rows"], "file_count": len(files)})
        result[name] = values
    train, validation, test = (result[name] for name in ("train", "validation", "test"))
    train_paths = defaultdict(Counter)
    for row in train:
        train_paths[row["true_cwe"]][tuple(row["true_path"])] += 1
    path_by_leaf = {}
    for leaf, counts in train_paths.items():
        top = counts.most_common()
        if len(top) == 1 or top[0][1] > top[1][1]:
            path_by_leaf[leaf] = list(top[0][0])
    for leaf, paths in _enumerate_depth3_paths(children).items():
        if leaf not in path_by_leaf and len(paths) == 1:
            path_by_leaf[leaf] = list(paths[0])
    split_stats = {"dataset": dataset, "input_records": {k: len(v) for k,v in raw.items()},
        "eligible_commits_before_run_manifest": {k: len(v) for k,v in pool.items()},
        "selected_commit_targets": {k: len(v) for k,v in result.items()},
        "selected_commit_keys": {k: [x["commit_key"] for x in v] for k,v in result.items()},
        "per_split_grouping": stats, "training_reference_filter": reference_filter,
        "split_integrity": audit, "repository_overlap_allowed": True,
        "split_manifest_source": str(benchmark_manifest or run_config_path or "all eligible original partitions"),
        "input_sha256": hashes, "taxonomy": tax_meta}
    return train, validation, test, children, path_by_leaf, split_stats


def _enumerate_depth3_paths(children):
    by_leaf = defaultdict(list)
    stack = [(ROOT, ())]
    while stack:
        parent, path = stack.pop()
        if len(path) == 3:
            by_leaf[path[-1]].append(path)
            continue
        for child in sorted(children.get(parent, set()), reverse=True):
            if child not in path:
                stack.append((child, path + (child,)))
    return {leaf: sorted(set(paths)) for leaf, paths in by_leaf.items()}


def _path_for_leaf(leaf, path_by_leaf):
    return list(path_by_leaf.get(leaf, []))


def _valid_prediction_path(path, children):
    if not isinstance(path, (list, tuple)):
        return []
    path = [str(x).upper().strip() for x in path]
    return path if _path_is_valid(path, children) else []


def _make_prediction(example, pred_path, children, extra=None):
    pred_path = _valid_prediction_path(pred_path, children)
    pred_leaf = pred_path[-1] if pred_path else "NO_PREDICTION"
    row = {"example_id": example["example_id"], "commit_key": example["commit_key"],
           "key": example["commit_key"], "commit_sha": example["commit_sha"],
           "true_cwe": example["true_cwe"], "pred_cwe": pred_leaf,
           "true_path": example["true_path"], "ground_truth": example["true_path"],
           "pred_path": pred_path, "prediction": pred_path,
           "correct": int(bool(pred_path) and pred_path == example["true_path"])}
    if extra:
        row.update(extra)
    return row


def _metrics(predictions):
    from sklearn.metrics import f1_score, matthews_corrcoef
    if not predictions:
        raise ValueError("Cannot evaluate an empty prediction list")
    keys = [row.get("key", row.get("commit_key")) for row in predictions]
    if any(key is None for key in keys) or len(keys) != len(set(keys)):
        raise ValueError("Prediction keys must be present and unique")
    if any(len(row["true_path"]) != 3 for row in predictions):
        raise ValueError("Expected depth-three ground truth for every target")
    levels = {}
    for depth in range(3):
        gold = [x["true_path"][depth] for x in predictions]
        predicted = [(x["pred_path"][depth] if len(x["pred_path"]) > depth else "__ABSTAIN__") for x in predictions]
        levels[f"level_{depth+1}"] = {
            "n": len(gold),
            "weighted_f1": float(f1_score(gold, predicted, average="weighted", zero_division=0)),
            "macro_f1": float(f1_score(gold, predicted, average="macro", zero_division=0)),
            "mcc": float(matthews_corrcoef(gold, predicted)) if len(set(gold)) > 1 and len(set(predicted)) > 1 else 0.0,
            "accuracy": float(sum(a == b for a, b in zip(gold, predicted)) / len(gold)) if gold else 0.0}
    gold_leaf = [x["true_path"][2] for x in predictions]
    pred_leaf = [x["pred_path"][2] if len(x["pred_path"]) == 3 else "__ABSTAIN__" for x in predictions]
    prefix_fractions = []
    for row in predictions:
        prefix = 0
        for g, p in zip(row["true_path"], row["pred_path"]):
            if g != p:
                break
            prefix += 1
        prefix_fractions.append(prefix / 3.0)
    return {"n": len(predictions),
        "weighted_f1": float(f1_score(gold_leaf, pred_leaf, average="weighted", zero_division=0)),
        "macro_f1": float(f1_score(gold_leaf, pred_leaf, average="macro", zero_division=0)),
        "mcc": float(matthews_corrcoef(gold_leaf, pred_leaf)) if len(set(gold_leaf)) > 1 and len(set(pred_leaf)) > 1 else 0.0,
        "path_fraction_pf": float(sum(prefix_fractions)/len(prefix_fractions)),
        "path_fraction_definition": "mean_correct_contiguous_prefix_length_over_gold_path_length",
        "path_exact_accuracy": float(sum(x["pred_path"] == x["true_path"] for x in predictions)/len(predictions)),
        "abstention_rate": float(sum(not x["pred_path"] for x in predictions)/len(predictions)),
        "level_metrics": levels}


def _save_split(out_dir, split, predictions):
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    metrics = _metrics(predictions)
    (out/f"{split}_predictions.json").write_text(json.dumps(predictions, indent=2, ensure_ascii=False), encoding="utf-8")
    (out/f"{split}_metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    return metrics


def _save_run_metadata(out_dir, script_name, config, split_stats):
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    config = dict(config)
    config["script"] = script_name
    config["script_sha256"] = _sha256_file(Path(__file__).with_name(script_name))
    config["shared_code_sha256"] = {name: _sha256_file(Path(__file__).with_name(name)) for name in ("benchmark_protocol.py", "patch_input.py", "split_integrity.py")}
    config["split_statistics"] = split_stats
    config["split_keys"] = split_stats.get("selected_commit_keys", {})
    (out/"run_config.json").write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
    (out/"dataset_statistics.json").write_text(json.dumps(split_stats, indent=2, ensure_ascii=False), encoding="utf-8")
    (out/"split_keys.json").write_text(json.dumps(config["split_keys"], indent=2, ensure_ascii=False), encoding="utf-8")


def _cache_file(out_dir, split, method, model, example, prompt, parameters):
    payload = {"method": method, "model": model, "commit_key": example["commit_key"],
               "prompt": prompt, "parameters": parameters}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    path = Path(out_dir)/"cache"/split/f"{digest}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _extract_json(raw):
    if not raw:
        return {}
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip(), flags=re.I)
    match = re.search(r"\{.*\}", cleaned, flags=re.S)
    if not match:
        return {}
    try:
        value = json.loads(match.group(0))
        return value if isinstance(value, dict) else {}
    except json.JSONDecodeError:
        return {}


def _usage(response):
    u = getattr(response, "usage", None)
    if u is None:
        return {"prompt_tokens": None, "completion_tokens": None, "total_tokens": None}
    return {"prompt_tokens": getattr(u, "prompt_tokens", None),
            "completion_tokens": getattr(u, "completion_tokens", None),
            "total_tokens": getattr(u, "total_tokens", None)}


def _client(base_url, api_key_env):
    from openai import OpenAI
    key = os.getenv(api_key_env)
    if not key:
        raise RuntimeError(f"Missing API key environment variable {api_key_env}; no heuristic or retrieval-only fallback is permitted")
    return OpenAI(api_key=key, base_url=base_url)


def _llm_request(client, model, messages, temperature, max_tokens, out_dir, split, method, example, parameters, force_refresh=False):
    prompt = json.dumps(messages, ensure_ascii=False, sort_keys=True)
    cache = _cache_file(out_dir, split, method, model, example, prompt,
                        {**parameters, "temperature": temperature, "max_tokens": max_tokens, "base_url": str(getattr(client, "base_url", ""))})
    if cache.is_file() and not force_refresh:
        started = time.perf_counter()
        saved = json.loads(cache.read_text(encoding="utf-8"))
        replay_elapsed = time.perf_counter()-started
        return saved.get("response", ""), saved.get("usage", {}), replay_elapsed, True, float(saved.get("elapsed_seconds", 0.0))
    started = time.perf_counter()
    response = client.chat.completions.create(model=model, messages=messages,
        temperature=temperature, max_tokens=max_tokens)
    elapsed = time.perf_counter()-started
    raw = response.choices[0].message.content or ""
    usage = _usage(response)
    temp = cache.with_suffix(".tmp")
    temp.write_text(json.dumps({"response": raw, "usage": usage, "elapsed_seconds": elapsed,
        "model": model, "method": method, "request_sha256": hashlib.sha256(prompt.encode()).hexdigest()},
        ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(cache)
    return raw, usage, elapsed, False, elapsed


def _usage_summary(predictions):
    out = {"cache_hits": sum(bool(x.get("cache_hit")) for x in predictions),
           "cache_misses": sum(not bool(x.get("cache_hit")) for x in predictions)}
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        logical = [x.get(key) for x in predictions if isinstance(x.get(key), (int, float))]
        live = [x.get(key) for x in predictions if not x.get("cache_hit") and isinstance(x.get(key), (int, float))]
        out[f"logical_{key}"] = int(sum(logical)) if logical else None
        out[f"live_{key}"] = int(sum(live)) if live else None
    times = [x.get("inference_seconds") for x in predictions if isinstance(x.get("inference_seconds"), (int, float))]
    original = [x.get("original_generation_seconds") for x in predictions if isinstance(x.get("original_generation_seconds"), (int, float))]
    out["measured_elapsed_seconds"] = float(sum(times)) if times else None
    out["mean_measured_elapsed_seconds_per_commit"] = float(sum(times)/len(times)) if times else None
    out["original_generation_seconds_for_cached_items"] = float(sum(original)) if original else 0.0
    out["mean_logical_tokens_per_patch"] = (out["logical_total_tokens"] / len(predictions)) if out["logical_total_tokens"] is not None else None
    costs = [row.get("estimated_replayed_request_cost_usd") for row in predictions]
    out["mean_estimated_api_cost_per_patch_usd"] = sum(costs) / len(costs) if costs and all(isinstance(v, (int, float)) for v in costs) else None
    out["timing_mode"] = "mixed_cache_replay_and_live_generation" if out["cache_hits"] else "live_generation"
    return out


def _add_protocol_args(ap):
    ap.add_argument("--dataset", choices=["treevul", "primevul"], required=True)
    ap.add_argument("--data-dir", required=True, help="Directory containing train_set.json, validation_set.json, test_set.json")
    ap.add_argument("--taxonomy-csv", required=True, help="Frozen MITRE CWE View-1000 CSV")
    ap.add_argument("--benchmark-manifest", default=None, help="CWEMap benchmark_manifest.json")
    ap.add_argument("--run-config", default=None, help="Optional CWEMap run_config.json; enforces identical selected commit keys and input/taxonomy checksums")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=42)


def _add_llm_args(ap):
    ap.add_argument("--base-url", default="https://api.deepseek.com")
    ap.add_argument("--model", default="deepseek-v4-flash")
    ap.add_argument("--api-key-env", default="DEEPSEEK_API_KEY")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--max-output-tokens", type=int, default=400)
    ap.add_argument("--input-price-per-million", type=float, default=None)
    ap.add_argument("--output-price-per-million", type=float, default=None)
    ap.add_argument("--refresh-cache", action="store_true", help="Force live API generation even when a matching cache entry exists")


def _llm_cost(usage, input_price, output_price):
    if input_price is None or output_price is None:
        return None
    pin, pout = usage.get("prompt_tokens"), usage.get("completion_tokens")
    if not isinstance(pin, (int, float)) or not isinstance(pout, (int, float)):
        return None
    return (pin*input_price + pout*output_price)/1_000_000



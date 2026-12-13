#!/usr/bin/env python3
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


def _scrub(text):
    # Exact identifier/URL sanitization used by CWEMap's core scrub().
    text = str(text or "")
    text = re.sub(r"\bCVE-\d{4}-\d+\b", "[REDACTED_ID]", text, flags=re.I)
    text = re.sub(r"\bCWE[-_]?\d+\b", "[REDACTED_ID]", text, flags=re.I)
    text = re.sub(r"https?://\S+", "[REDACTED_URL]", text)
    return text


def _read_rows(path):
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(p)
    raw = p.read_text(encoding="utf-8-sig")
    suffix = p.suffix.lower()
    if suffix in {".jsonl", ".ndjson"}:
        rows = []
        for line_no, line in enumerate(raw.splitlines(), 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at {p}:{line_no}: {exc}") from exc
            if isinstance(item, dict):
                rows.append(item)
        return rows
    if suffix == ".json":
        obj = json.loads(raw)
    else:
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            rows = []
            for line_no, line in enumerate(raw.splitlines(), 1):
                if line.strip():
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Cannot parse {p} as JSON or JSONL at line {line_no}: {exc}") from exc
                    if isinstance(item, dict):
                        rows.append(item)
            return rows
    if isinstance(obj, dict):
        obj = next((obj[k] for k in ("data", "records", "items", "samples", "commits")
                    if isinstance(obj.get(k), list)), None)
    if not isinstance(obj, list):
        raise ValueError(f"{p}: expected a JSON list or an object containing data/records/items/samples/commits")
    return [x for x in obj if isinstance(x, dict)]


def _cwe_path(record):
    # Mirrors CWEMap's cwe_path(): ambiguous/malformed paths are rejected, not repaired.
    raw = record.get("path_list", [])
    if not isinstance(raw, list) or not raw:
        return ()
    candidates = [raw] if all(isinstance(x, str) for x in raw) else raw
    valid = []
    for candidate in candidates:
        if not isinstance(candidate, (list, tuple)) or not candidate:
            continue
        normalized = tuple(str(x).upper().strip() for x in candidate)
        if all(_CWE_RE.fullmatch(x) for x in normalized):
            valid.append(normalized)
    unique = set(valid)
    return next(iter(unique)) if len(unique) == 1 else ()


def _canonicalize_repository(value):
    # Same normalization policy as split_integrity.py.
    from urllib.parse import unquote, urlsplit
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        scp = re.match(r"^(?:[^@/]+@)?([^:/\s]+):(.+)$", raw)
        if scp:
            host, path = scp.groups()
            raw = f"https://{host}/{path}"
        elif raw.lower().startswith(("github.com/", "www.github.com/")):
            raw = "https://" + raw
    if "://" not in raw:
        normalized = raw.replace("\\", "/").rstrip("/")
        return normalized[:-4] if normalized.lower().endswith(".git") else normalized
    parsed = urlsplit(raw)
    host = (parsed.hostname or "").lower()
    if not host:
        return raw.rstrip("/")
    if host == "www.github.com":
        host = "github.com"
    port = parsed.port
    netloc = f"{host}:{port}" if port and port not in {80, 443, 22} else host
    path = re.sub(r"/+", "/", unquote(parsed.path or "").replace("\\", "/")).rstrip("/")
    if path.lower().endswith(".git"):
        path = path[:-4]
    if host == "github.com":
        path = path.lower()
    return f"https://{netloc}{path}"


def _path_is_valid(path, children):
    if len(path) != 3:
        return False
    parent = ROOT
    for child in path:
        if child not in children.get(parent, set()):
            return False
        parent = child
    return True


def _taxonomy(taxonomy_csv):
    p = Path(taxonomy_csv)
    if not p.is_file():
        raise FileNotFoundError(p)
    with p.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        required = {"CWE-ID", "Related Weaknesses"}
        if not required.issubset(set(reader.fieldnames or [])):
            raise ValueError(f"Frozen MITRE taxonomy must contain {sorted(required)}")
        rows = list(reader)
    ids = set()
    relations = []
    for row in rows:
        raw_id = str(row.get("CWE-ID", "")).strip()
        if raw_id.isdigit():
            child = f"CWE-{int(raw_id)}"
            ids.add(child)
            relations.append((child, str(row.get("Related Weaknesses") or "")))
    if not ids:
        raise ValueError("No CWE-ID rows found in frozen taxonomy")
    parents = defaultdict(set)
    children = defaultdict(set)
    for child, text in relations:
        for match in _VIEW1000_CHILD.finditer(text):
            parent = f"CWE-{int(match.group(1))}"
            if parent in ids:
                children[parent].add(child)
                parents[child].add(parent)
    roots = sorted(ids - set(parents))
    if not roots:
        raise ValueError("No roots found in MITRE CWE View 1000")
    children[ROOT].update(roots)
    for node in ids:
        children.setdefault(node, set())
    # Reject cycles in the selected frozen view.
    visiting, visited = set(), set()
    def visit(node):
        if node in visiting:
            raise ValueError(f"Cycle detected in CWE View 1000 at {node}")
        if node in visited:
            return
        visiting.add(node)
        for nxt in children.get(node, ()):
            visit(nxt)
        visiting.remove(node)
        visited.add(node)
    visit(ROOT)
    for node in ids:
        visit(node)
    return children, {"source": "MITRE_CWE_CSV_VIEW_1000", "node_count": len(ids),
                      "edge_count": sum(len(v) for v in children.values()), "root_count": len(roots),
                      "taxonomy_sha256": _sha256_file(p)}


def _group_commit_rows(rows, split_name, dataset):
    # Mirrors core.pick_patches(): canonical (repo, commit_id), complete path,
    # all changed files retained, conflicting-path commits excluded.
    groups = {}
    excluded = Counter()
    for index, row in enumerate(rows):
        repo = _canonicalize_repository(row.get("repo"))
        commit = str(row.get("commit_id") or "").strip().lower()
        if not repo or not commit:
            excluded["missing_repo_or_commit"] += 1
            continue
        if dataset == "primevul":
            from urllib.parse import urlsplit
            parsed_repo = urlsplit(repo)
            repo_parts = [part for part in parsed_repo.path.split("/") if part]
            if parsed_repo.scheme != "https" or not parsed_repo.netloc or len(repo_parts) < 2:
                raise ValueError(f"PrimeVul requires a canonical repository URL; example: {row.get('repo')}")
            if not _SHA1_RE.fullmatch(commit):
                raise ValueError(f"PrimeVul requires full 40-character commit SHA; example: {commit}")
        removed = _code_join(row.get("REM_DIFF"))
        added = _code_join(row.get("ADD_DIFF"))
        if not removed.strip() and not added.strip():
            excluded["no_changed_code"] += 1
            continue
        key = f"{repo}::{commit}"
        path = _cwe_path(row)
        group = groups.setdefault(key, {"repo": repo, "commit_id": commit, "labels": set(),
            "files": {}, "messages": [], "descriptions": [], "source_rows": 0})
        group["source_rows"] += 1
        if path:
            group["labels"].add(path)
        filename = str(row.get("file_name", "<unknown>") or "<unknown>").strip()
        context = _code_join(row.get("method_context", row.get("context", "")))
        bucket = group["files"].setdefault(filename, {"before": [], "after": [], "contexts": []})
        for field, value in (("before", removed), ("after", added), ("contexts", context)):
            if value.strip() and value not in bucket[field]:
                bucket[field].append(value)
        msg = ""
        for field in ("msg", "commit_message", "message", "subject", "commit_msg"):
            if row.get(field) not in (None, "", []):
                msg = _code_join(row[field]).strip()
                if msg:
                    break
        desc = ""
        for field in ("vulnerability_description", "bug_description", "description", "cve_description",
                      "issue_description", "bug_report", "summary"):
            if row.get(field) not in (None, "", []):
                desc = _code_join(row[field]).strip()
                if desc:
                    break
        if msg and msg not in group["messages"]:
            group["messages"].append(msg)
        if desc and desc not in group["descriptions"]:
            group["descriptions"].append(desc)

    output = {}
    for key, group in groups.items():
        if len(group["labels"]) != 1:
            excluded["missing_or_conflicting_path"] += 1
            continue
        files = []
        for filename, values in sorted(group["files"].items()):
            files.append({"file_name": filename,
                          "before": "\n\n".join(values["before"]),
                          "after": "\n\n".join(values["after"]),
                          "method_context": "\n\n".join(values["contexts"])})
        if not files:
            excluded["no_files_after_grouping"] += 1
            continue
        true_path = next(iter(group["labels"]))
        # Same source fields and scrub policy as CWEMap's prompt input.
        prompt_files = [{"file_name": _scrub(x["file_name"]), "before": _scrub(x["before"]),
                         "after": _scrub(x["after"]), "method_context": _scrub(x["method_context"])}
                        for x in files]
        transition = []
        removed_parts, added_parts = [], []
        for x in prompt_files:
            if x["before"].strip() or x["after"].strip():
                transition.append(f"FILE {x['file_name']} REMOVED {x['before']} ADDED {x['after']}")
            if x["before"].strip(): removed_parts.append(f"FILE {x['file_name']}\n{x['before']}")
            if x["after"].strip(): added_parts.append(f"FILE {x['file_name']}\n{x['after']}")
        output[key] = {"example_id": key, "commit_key": key, "repo": group["repo"],
            "commit_sha": group["commit_id"], "true_path": list(true_path), "true_cwe": true_path[-1],
            "files": prompt_files, "input_patch": json.dumps(prompt_files, ensure_ascii=False),
            "treevul_input": "\nDIFF_HUNK\n".join(transition),
            "removed_code": "\n\n".join(removed_parts), "added_code": "\n\n".join(added_parts),
            "commit_message": _scrub("\n\n".join(group["messages"])),
            "vulnerability_description": _scrub("\n\n".join(group["descriptions"])),
            "source_rows": group["source_rows"], "file_count": len(files)}
    stats = {"input_records": len(rows), "eligible_commit_targets": len(output),
             "excluded": dict(excluded), "grouped_file_function_records": sum(max(0, x["source_rows"]-1) for x in output.values())}
    return output, stats


def _load_protocol(data_dir, dataset, taxonomy_csv, run_config_path=None):
    data_dir = Path(data_dir)
    split_paths = {name: data_dir / f"{name}_set.json" for name in ("train", "validation", "test")}
    raw = {name: _read_rows(path) for name, path in split_paths.items()}
    for name, rows in raw.items():
        for i, row in enumerate(rows):
            if not row.get("repo") or not row.get("commit_id"):
                raise ValueError(f"{name} record {i} lacks repo or commit_id; expected CWEMap prepared inputs")
    identity_sets = {}
    sha_sets = {}
    repo_sets = {}
    for name, rows in raw.items():
        identity_sets[name] = {( _canonicalize_repository(x.get("repo")), str(x.get("commit_id") or "").strip().lower()) for x in rows}
        sha_sets[name] = {str(x.get("commit_id") or "").strip().lower() for x in rows if x.get("commit_id")}
        repo_sets[name] = {_canonicalize_repository(x.get("repo")) for x in rows if x.get("repo")}
    for left, right in (("train", "validation"), ("train", "test"), ("validation", "test")):
        overlap = identity_sets[left] & identity_sets[right]
        if overlap:
            raise ValueError(f"Same canonical repository+commit occurs in {left}/{right}: {sorted(overlap)[:5]}")
    shared_val_test_sha = sha_sets["validation"] & sha_sets["test"]
    if shared_val_test_sha:
        raise ValueError(f"A commit SHA occurs in both validation and test: {sorted(shared_val_test_sha)[:5]}")
    target_shas = sha_sets["validation"] | sha_sets["test"]
    filtered_train = [x for x in raw["train"] if str(x.get("commit_id") or "").strip().lower() not in target_shas]
    reference_filter = {"rule": "remove every training record whose normalized commit_id appears in validation or test, across repositories",
        "training_records_before": len(raw["train"]), "training_records_after": len(filtered_train),
        "training_records_removed": len(raw["train"])-len(filtered_train),
        "validation_test_shared_sha_count": 0, "repository_disjoint_required": False}
    group_rows = {"train": filtered_train, "validation": raw["validation"], "test": raw["test"]}
    grouped, stats = {}, {}
    for name, rows in group_rows.items():
        grouped[name], stats[name] = _group_commit_rows(rows, name, dataset)
        if not grouped[name]:
            raise ValueError(f"No eligible commit targets remain in {name}")

    run_cfg = None
    if run_config_path:
        run_cfg = json.loads(Path(run_config_path).read_text(encoding="utf-8"))
        cfg_dataset = str(run_cfg.get("dataset", "")).lower()
        if cfg_dataset and cfg_dataset != dataset:
            raise ValueError(f"CWEMap run_config dataset={cfg_dataset}, but baseline dataset={dataset}")
        expected_hashes = run_cfg.get("input_sha256", {})
        for name, path in split_paths.items():
            expected = expected_hashes.get(path.name)
            if expected and expected != _sha256_file(path):
                raise ValueError(f"Input checksum mismatch for {path.name}; use the exact files used by CWEMap")
        expected_tax = run_cfg.get("taxonomy_csv_sha256")
        if expected_tax and expected_tax != _sha256_file(taxonomy_csv):
            raise ValueError("Taxonomy checksum mismatch with CWEMap run_config")
        expected_keys = run_cfg.get("split_keys")
        if not isinstance(expected_keys, dict):
            raise ValueError("CWEMap run_config has no split_keys manifest")
        selected = {}
        for name in ("train", "validation", "test"):
            keys = expected_keys.get(name)
            if not isinstance(keys, list) or not keys:
                raise ValueError(f"CWEMap run_config lacks non-empty {name} split_keys")
            missing = set(keys) - set(grouped[name])
            if missing:
                raise ValueError(f"Cannot reconstruct {len(missing)} {name} commit keys from supplied input; examples={sorted(missing)[:5]}")
            selected[name] = {key: grouped[name][key] for key in keys}
        grouped = selected
    else:
        # Full eligible original partitions; no re-splitting, random sampling, or rebalancing.
        grouped = {name: dict(sorted(values.items())) for name, values in grouped.items()}

    # The same frozen View-1000 taxonomy is applied to every baseline and every split.
    children, tax_meta = _taxonomy(taxonomy_csv)
    for name, values in grouped.items():
        invalid = [(key, row["true_path"]) for key, row in values.items() if not _path_is_valid(row["true_path"], children)]
        if invalid:
            raise ValueError(f"{name}: {len(invalid)} ground-truth paths are not valid in frozen CWE View 1000; examples={invalid[:5]}")
    # The split key order is kept from CWEMap's run_config when supplied.
    train = list(grouped["train"].values())
    validation = list(grouped["validation"].values())
    test = list(grouped["test"].values())
    train_path_counts = defaultdict(Counter)
    for row in train:
        train_path_counts[row["true_cwe"]][tuple(row["true_path"])] += 1
    path_by_leaf = {}
    for leaf, counts in train_path_counts.items():
        top = counts.most_common()
        if top and (len(top) == 1 or top[0][1] > top[1][1]):
            path_by_leaf[leaf] = list(top[0][0])
    # For training-unseen labels, only use a unique taxonomy path; never guess among parents.
    taxonomy_paths = _enumerate_depth3_paths(children)
    for leaf, paths in taxonomy_paths.items():
        if leaf not in path_by_leaf and len(paths) == 1:
            path_by_leaf[leaf] = list(paths[0])
    repository_overlap = {}
    for left, right in (("train", "validation"), ("train", "test"), ("validation", "test")):
        repository_overlap[f"{left}_{right}"] = sorted(repo_sets[left] & repo_sets[right])
    split_stats = {"dataset": dataset, "input_records": {k: len(v) for k, v in raw.items()},
        "eligible_commits_before_run_manifest": {k: len(v) for k, v in stats.items()},
        "selected_commit_targets": {"train": len(train), "validation": len(validation), "test": len(test)},
        "selected_commit_keys": {"train": [x["commit_key"] for x in train],
                                 "validation": [x["commit_key"] for x in validation],
                                 "test": [x["commit_key"] for x in test]},
        "per_split_grouping": stats, "training_reference_filter": reference_filter,
        "repository_counts": {k: len(v) for k, v in repo_sets.items()},
        "repository_overlap": {k: {"count": len(v), "examples": v[:20]} for k, v in repository_overlap.items()},
        "repository_overlap_allowed": True, "split_manifest_source": str(run_config_path) if run_config_path else "all eligible commits in supplied original partitions",
        "taxonomy": tax_meta}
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
           "commit_sha": example["commit_sha"], "true_cwe": example["true_cwe"],
           "pred_cwe": pred_leaf, "true_path": example["true_path"], "pred_path": pred_path,
           "correct": int(bool(pred_path) and pred_path == example["true_path"])}
    if extra:
        row.update(extra)
    return row


def _metrics(predictions):
    from sklearn.metrics import f1_score, matthews_corrcoef
    if not predictions:
        raise ValueError("Cannot evaluate an empty prediction list")
    levels = {}
    for depth in range(3):
        gold = [x["true_path"][depth] for x in predictions]
        predicted = [(x["pred_path"][depth] if len(x["pred_path"]) > depth else "__ABSTAIN__") for x in predictions]
        levels[f"level_{depth+1}"] = {
            "n": len(gold),
            "weighted_f1": float(f1_score(gold, predicted, average="weighted", zero_division=0)),
            "macro_f1": float(f1_score(gold, predicted, average="macro", zero_division=0)),
            "mcc": float(matthews_corrcoef(gold, predicted)) if gold else 0.0,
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
        "mcc": float(matthews_corrcoef(gold_leaf, pred_leaf)) if gold_leaf else 0.0,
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
    config["script_sha256"] = _sha256_file(__file__)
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
                        {**parameters, "temperature": temperature, "max_tokens": max_tokens})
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
    cache.write_text(json.dumps({"response": raw, "usage": usage, "elapsed_seconds": elapsed,
        "model": model, "method": method, "request_sha256": hashlib.sha256(prompt.encode()).hexdigest()},
        ensure_ascii=False, indent=2), encoding="utf-8")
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
    out["timing_mode"] = "mixed_cache_replay_and_live_generation" if out["cache_hits"] else "live_generation"
    return out


def _add_protocol_args(ap):
    ap.add_argument("--dataset", choices=["treevul", "primevul"], required=True)
    ap.add_argument("--data-dir", required=True, help="Directory containing train_set.json, validation_set.json, test_set.json")
    ap.add_argument("--taxonomy-csv", required=True, help="Frozen MITRE CWE View-1000 CSV")
    ap.add_argument("--run-config", default=None, help="Optional CWEMap run_config.json; enforces identical selected commit keys and input/taxonomy checksums")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=42)


def _add_llm_args(ap):
    ap.add_argument("--base-url", default="https://api.deepseek.com")
    ap.add_argument("--model", default="DeepSeek-V4-Flash")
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


def _entity_tokens(text):
    # Deterministic code/API/path entities; no target labels or test metadata enter this stage.
    tokens=re.findall(r"[A-Za-z_$][A-Za-z0-9_$]{2,}|[A-Za-z_][A-Za-z0-9_./\\-]{2,}",text or "")
    stop={"return","public","private","static","void","class","function","string","false","true","null","this","else","while","switch"}
    return [x.lower() for x in tokens if x.lower() not in stop]


def main():
    ap=argparse.ArgumentParser(description="VulRead-style KG-guided LLM CWE baseline")
    _add_protocol_args(ap); _add_llm_args(ap)
    ap.add_argument("--top-k",type=int,default=12);ap.add_argument("--max-input-chars",type=int,default=10000)
    ap.add_argument("--max-reference-chars",type=int,default=900)
    ap.add_argument("--abstraction-classes-json",default=None,
        help="Optional JSON containing the 13 source-defined VulReaD abstraction classes; when supplied, schema must be exactly 13 classes")
    a=ap.parse_args()
    if a.top_k<1: ap.error("top-k must be positive")
    tr,va,te,children,path_by_leaf,split_stats=_load_protocol(a.data_dir,a.dataset,a.taxonomy_csv,a.run_config)
    client=_client(a.base_url,a.api_key_env)
    # Build CWE hierarchy + patch-entity relations exclusively from training commits.
    docs=[]; df=Counter(); entity_to_cwe=defaultdict(Counter); cwe_to_paths=defaultdict(Counter)
    for ex in tr:
        text="\n".join([f["file_name"]+"\n"+f["before"]+"\n"+f["after"]+"\n"+f["method_context"] for f in ex["files"]])
        ents=Counter(_entity_tokens(text))
        if not ents: continue
        docs.append({"id":ex["commit_key"],"cwe":ex["true_cwe"],"path":ex["true_path"],"entities":ents,"patch":text[:a.max_reference_chars]})
        cwe_to_paths[ex["true_cwe"]][tuple(ex["true_path"])] += 1
        for entity,count in ents.items(): df[entity]+=1;entity_to_cwe[entity][ex["true_cwe"]]+=count
    if not docs: raise ValueError("No training patch entities are available for VulRead KG construction")
    abstraction_schema=None
    if a.abstraction_classes_json:
        abstraction_schema=json.loads(Path(a.abstraction_classes_json).read_text(encoding="utf-8"))
        if isinstance(abstraction_schema,dict): abstraction_schema=abstraction_schema.get("classes")
        if not isinstance(abstraction_schema,list) or len(abstraction_schema)!=13:
            raise ValueError("VulRead abstraction schema must contain exactly the 13 classes from the source artifact")
        if any(not isinstance(x,dict) or not x.get("name") or not x.get("description") for x in abstraction_schema):
            raise ValueError("Each abstraction class must provide name and description")
    # Optional CWE-to-abstraction mapping: keyword rules only when the supplied
    # source schema includes keywords. Missing descriptions/schema are never invented.
    cwe_class_edges=defaultdict(list)
    if abstraction_schema is not None:
        cwe_text={}
        with open(a.taxonomy_csv,"r",encoding="utf-8-sig",newline="") as f:
            for row in csv.DictReader(f):
                if str(row.get("CWE-ID","")).strip().isdigit():
                    cid=f"CWE-{int(row['CWE-ID'])}"
                    cwe_text[cid]=" ".join(str(row.get(k) or "") for k in ("Name","Description","Extended Description"))
        for cwe,description in cwe_text.items():
            matches=[]
            for cls in abstraction_schema:
                kws=[str(k).lower() for k in cls.get("keywords",[]) if str(k).strip()]
                if kws and any(k in description.lower() for k in kws): matches.append(cls["name"])
            if matches: cwe_class_edges[cwe]=matches
        if not cwe_class_edges:
            raise ValueError("No CWE-to-abstraction mappings were produced. Check the supplied CWE description fields and 13-class keyword schema.")
    def retrieve(ex):
        text="\n".join([f["file_name"]+"\n"+f["before"]+"\n"+f["after"]+"\n"+f["method_context"] for f in ex["files"]])
        q=Counter(_entity_tokens(text)); scored=[]
        for doc in docs:
            score=0.0
            for entity,n in q.items():
                dn=doc["entities"].get(entity,0)
                if dn:
                    idf=math.log(1+len(docs)/(1+df[entity]));score+=min(n,dn)*idf
            if score>0: scored.append((score,doc))
        scored.sort(key=lambda z:(-z[0],z[1]["id"]))
        refs=scored[:a.top_k]; candidate=Counter()
        for rank,(score,doc) in enumerate(refs,1): candidate[doc["cwe"]]+=score/rank
        for entity,n in q.items():
            for cwe,w in entity_to_cwe.get(entity,{}).items(): candidate[cwe]+=.05*w*math.log1p(df[entity])
        cands=[c for c,_ in candidate.most_common(a.top_k) if c in path_by_leaf]
        return text,refs,cands
    def infer(rows,split):
        outputs=[]
        for ex in rows:
            target,refs,candidates=retrieve(ex)
            if not candidates:
                outputs.append(_make_prediction(ex,[],children,{"method":"VulRead-style KG-guided reasoning adaptation","abstention_reason":"no training-derived CWE candidate","inference_seconds":0.0,"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}))
                continue
            ref_context=[{"commit_key":d["id"],"cwe":d["cwe"],"cwe_path":d["path"],"retrieval_score":round(float(score),6),"patch_excerpt":d["patch"]} for score,d in refs]
            kg_edges=[]
            q_entities=Counter(_entity_tokens(target))
            for ent in list(q_entities)[:80]:
                for cwe,count in entity_to_cwe.get(ent,{}).most_common(5):
                    if cwe in candidates: kg_edges.append({"entity":ent,"relation":"observed_in_training_patch_labeled_as","cwe":cwe,"count":int(count)})
            candidate_paths={c:path_by_leaf[c] for c in candidates}
            class_context={c:cwe_class_edges.get(c,[]) for c in candidates} if abstraction_schema else {}
            prompt=("Classify this already-identified security-fixing commit by its terminal CWE. Use only the supplied training-derived security knowledge graph and retrieved training commits. "
                "Explain the vulnerability mechanism briefly, then return JSON only: {\"cwe_id\":\"CWE-123\",\"reasoning\":\"...\"}. "
                "Choose only from the candidate CWE identifiers. Do not infer from CVE/CWE strings in the target patch. If unsupported, return NO_PREDICTION.\n\n"
                +"TRAINING-DERIVED CWE CANDIDATES AND TAXONOMY PATHS:\n"+json.dumps(candidate_paths,ensure_ascii=False)
                +"\n\nTRAINING-ONLY ENTITY-TO-CWE KG EDGES:\n"+json.dumps(kg_edges[:200],ensure_ascii=False)
                +"\n\nOPTIONAL CWE ABSTRACTION LINKS:\n"+json.dumps(class_context,ensure_ascii=False)
                +"\n\nRETRIEVED TRAINING COMMIT EVIDENCE:\n"+json.dumps(ref_context,ensure_ascii=False)[:6000]
                +"\n\nTARGET COMMIT PATCH (labels and CVE/CWE identifiers sanitized):\n"+target[:a.max_input_chars])
            messages=[{"role":"system","content":"You are a software vulnerability reasoning model grounded in a training-only security knowledge graph."},{"role":"user","content":prompt}]
            raw,usage,elapsed,cache_hit,original_generation=_llm_request(client,a.model,messages,a.temperature,a.max_output_tokens,a.out,split,"VulRead",ex,{"top_k":a.top_k,"taxonomy_sha256":split_stats["taxonomy"]["taxonomy_sha256"],"abstraction_schema":_sha256_file(a.abstraction_classes_json) if a.abstraction_classes_json else None},a.refresh_cache)
            obj=_extract_json(raw); leaf=str(obj.get("cwe_id","")).upper().strip()
            if not _CWE_RE.fullmatch(leaf) or leaf not in candidates: leaf=""
            path=_path_for_leaf(leaf,path_by_leaf) if leaf else []
            replayed_cost=_llm_cost(usage,a.input_price_per_million,a.output_price_per_million)
            live_cost=0.0 if cache_hit else replayed_cost
            extra={"method":"VulRead-style KG-guided LLM reasoning adaptation","raw_response":raw,"reasoning":obj.get("reasoning"),
                "retrieved_reference_ids":[d["id"] for _,d in refs],"candidate_cwes":candidates,
                "knowledge_graph_source":"training partition only + frozen CWE View 1000",
                "abstraction_classes_used":bool(abstraction_schema),"inference_seconds":elapsed,"cache_hit":cache_hit,
                **usage,"estimated_api_cost_usd":cost}
            if not path: extra["abstention_reason"]="malformed, unsupported, or ambiguous CWE output"
            outputs.append(_make_prediction(ex,path,children,extra))
        return outputs
    cfg={"method":"VulRead-style KG-guided LLM reasoning adaptation",
        "fidelity_note":"The script operationalizes the manuscript's KG-guided reasoning comparison at commit level. It does not implement the original paper's Qwen2.5-32B teacher-generated valid/flawed rationale distillation or QLoRA/ORPO student fine-tuning. If the manuscript continues to claim the original pipeline is followed, this implementation is not sufficient; either add those stages or revise that claim.",
        "arguments":vars(a),"llm_model":a.model,"llm_base_url":a.base_url,
        "knowledge_graph_source":"training-only commit entities + frozen CWE hierarchy",
        "candidate_source":"training-only entity/CWE edges and retrieved training commits",
        "abstraction_classes_source":a.abstraction_classes_json or None,
        "uses_cwemap_components":False,"test_labels_in_prompt":False}
    _save_run_metadata(a.out,"VulRead.py",cfg,split_stats)
    vp=infer(va,"validation");tp=infer(te,"test")
    vm=_save_split(a.out,"validation",vp);tm=_save_split(a.out,"test",tp)
    usage=_usage_summary(tp)
    (Path(a.out)/"resource_usage.json").write_text(json.dumps({"validation":_usage_summary(vp),"test":usage,
        "input_price_per_million":a.input_price_per_million,"output_price_per_million":a.output_price_per_million},indent=2),encoding="utf-8")
    print("validation",vm,"test",tm,"test_usage",usage)

if __name__=="__main__": main()

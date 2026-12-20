from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import random
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from vulread_usage import (DEFAULT_MAX_INPUT_TOKENS, DEFAULT_MAX_NEW_TOKENS,
    adapter_fingerprint, effective_context, effective_input_limit, bounded_prompt_ids,
    load_deployment_manifest, make_student_api_client, api_generate, summarize_inference)

ROOT = "__ROOT__"
DEFAULT_TEACHER_MODEL = "deepseek-v4-flash"
DEFAULT_STUDENT_MODEL = "deepseek-ai/deepseek-coder-6.7b-instruct"
_CWE_RE = re.compile(r"^CWE-\d+$", re.I)
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
_VIEW1000_CHILD = re.compile(r"NATURE:ChildOf:CWE ID:(\d+):VIEW ID:1000(?::|\b)", re.I)
_STOP_ENTITIES = {
    "return", "public", "private", "protected", "static", "void", "class",
    "function", "string", "false", "true", "null", "this", "else",
    "while", "switch", "case", "break", "continue", "const", "let",
    "var", "int", "long", "float", "double", "bool", "boolean",
    "new", "delete", "throw", "try", "catch", "finally", "import",
    "package", "include", "using", "namespace", "def", "self",
}


def _sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_obj(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _write_json(path: str | Path, value: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")


def _write_jsonl(path: str | Path, rows: list[dict[str, Any]]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def _read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    rows = []
    p = Path(path)
    with p.open("r", encoding="utf-8-sig") as f:
        for line_no, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at {p}:{line_no}: {exc}") from exc
            if isinstance(item, dict):
                rows.append(item)
    return rows












def _path_is_valid(path: list[str] | tuple[str, ...], children: dict[str, set[str]]) -> bool:
    if len(path) != 3:
        return False
    parent = ROOT
    for child in path:
        if child not in children.get(parent, set()):
            return False
        parent = child
    return True


def _taxonomy(taxonomy_csv: str | Path):
    p = Path(taxonomy_csv)
    if not p.is_file():
        raise FileNotFoundError(p)
    with p.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        required = {"CWE-ID", "Related Weaknesses"}
        if not required.issubset(set(reader.fieldnames or [])):
            raise ValueError(f"MITRE taxonomy CSV must contain {sorted(required)}")
        rows = list(reader)
    ids, relations, cwe_text = set(), [], {}
    for row in rows:
        raw_id = str(row.get("CWE-ID", "")).strip()
        if not raw_id.isdigit():
            continue
        cwe = f"CWE-{int(raw_id)}"
        ids.add(cwe)
        relations.append((cwe, str(row.get("Related Weaknesses") or "")))
        name = str(row.get("Name") or "").strip()
        description = str(row.get("Description") or "").strip()
        extended = str(row.get("Extended Description") or "").strip()
        cwe_text[cwe] = {"name": name, "description": description,
                         "extended_description": extended,
                         "text": " ".join(x for x in (name, description, extended) if x)}
    if not ids:
        raise ValueError("No CWE-ID rows found in taxonomy CSV")
    parents, children = defaultdict(set), defaultdict(set)
    for child, related in relations:
        for match in _VIEW1000_CHILD.finditer(related):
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
    visiting, visited = set(), set()
    def visit(node: str):
        if node in visiting:
            raise ValueError(f"Cycle in CWE View 1000 at {node}")
        if node in visited:
            return
        visiting.add(node)
        for nxt in children.get(node, ()):
            visit(nxt)
        visiting.remove(node)
        visited.add(node)
    visit(ROOT)
    return children, cwe_text, {
        "source": "MITRE_CWE_CSV_VIEW_1000",
        "node_count": len(ids),
        "edge_count": sum(len(v) for v in children.values()),
        "root_count": len(roots),
        "taxonomy_sha256": _sha256_file(p),
    }




def _load_protocol(data_dir, dataset, taxonomy_csv, run_config_path=None, benchmark_manifest=None):
    from benchmark_protocol import _load_protocol as load_shared
    train, validation, test, children, path_by_leaf, stats = load_shared(
        data_dir, dataset, taxonomy_csv, run_config_path, benchmark_manifest)
    _, cwe_text, _ = _taxonomy(taxonomy_csv)
    return train, validation, test, children, cwe_text, path_by_leaf, stats


def _load_abstraction_schema(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(
            f"Missing original VulReaD 13-class schema: {p}. The paper does not enumerate all 13 classes/keywords; "
            "supply the source artifact rather than using an invented taxonomy."
        )
    obj = _read_json(p)
    classes = obj.get("classes") if isinstance(obj, dict) else obj
    if not isinstance(classes, list) or len(classes) != 13:
        raise ValueError("The VulReaD abstraction schema must contain exactly 13 classes")
    seen = set()
    normalized = []
    for item in classes:
        if not isinstance(item, dict):
            raise ValueError("Each abstraction class must be a JSON object")
        name = str(item.get("name", "")).strip()
        desc = str(item.get("description", "")).strip()
        keywords = item.get("keywords")
        if not name or not desc or not isinstance(keywords, list) or not keywords:
            raise ValueError("Each class requires non-empty name, description, and curated keywords list")
        key = name.casefold()
        if key in seen:
            raise ValueError(f"Duplicate abstraction class: {name}")
        seen.add(key)
        normalized.append({"name": name, "description": desc,
                           "keywords": sorted({str(k).strip().casefold() for k in keywords if str(k).strip()})})
    return normalized


def _keyword_match(text: str, keyword: str) -> bool:
    if not keyword:
        return False
    haystack = re.sub(r"[^a-z0-9]+", " ", text.casefold())
    needle = re.sub(r"[^a-z0-9]+", " ", keyword.casefold()).strip()
    return bool(needle) and f" {needle} " in f" {haystack} "


def _build_base_kg(taxonomy_csv: str | Path, classes: list[dict[str, Any]],
                   children: dict[str, set[str]], cwe_text: dict[str, dict[str, str]],
                   embedding_model: str, embedding_device: str = "cpu") -> dict[str, Any]:
    """Build CWE/class graph with keyword-first, embedding-fallback mapping."""
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError as exc:
        raise RuntimeError("Install sentence-transformers to construct the original hybrid CWE/class mapping") from exc
    encoder = SentenceTransformer(embedding_model, device=embedding_device)
    class_descs = [x["description"] for x in classes]
    class_vecs = encoder.encode(class_descs, normalize_embeddings=True, convert_to_numpy=True)
    cwe_ids = sorted(cwe_text)
    cwe_descs = [cwe_text[c].get("text", "") or c for c in cwe_ids]
    cwe_vecs = encoder.encode(cwe_descs, normalize_embeddings=True, convert_to_numpy=True)
    similarities = cwe_vecs @ class_vecs.T
    class_names = [x["name"] for x in classes]
    cwe_to_classes, mapping_audit = {}, {}
    for idx, cwe in enumerate(cwe_ids):
        desc = cwe_text[cwe].get("text", "")
        direct = []
        for cls in classes:
            if any(_keyword_match(desc, kw) for kw in cls["keywords"]):
                direct.append(cls["name"])
        if direct:
            mapped = direct
            method = "keyword"
            scores = {name: None for name in mapped}
        else:
            best_idx = int(similarities[idx].argmax())
            mapped = [class_names[best_idx]]
            method = "embedding_fallback_top1"
            scores = {class_names[best_idx]: float(similarities[idx, best_idx])}
        cwe_to_classes[cwe] = mapped
        mapping_audit[cwe] = {"classes": mapped, "method": method, "similarity": scores}
    class_nodes = {x["name"]: {"description": x["description"], "keywords": x["keywords"]} for x in classes}
    cwe_nodes = {cwe: dict(cwe_text[cwe]) for cwe in cwe_ids}
    hierarchy_edges = []
    for parent, kids in children.items():
        if parent == ROOT:
            continue
        for child in sorted(kids):
            hierarchy_edges.append({"source": parent, "relation": "PARENT_OF", "target": child, "view": 1000})
    class_edges = []
    for cwe, mapped in cwe_to_classes.items():
        for class_name in mapped:
            class_edges.append({"source": class_name, "relation": "MAPS_TO_CWE", "target": cwe,
                                "mapping_method": mapping_audit[cwe]["method"]})
    return {
        "schema_id": "vulread-security-kg",
        "method": "VulReaD security KG with 13 abstraction classes",
        "class_schema_sha256": _sha256_obj(classes),
        "taxonomy_sha256": _sha256_file(taxonomy_csv),
        "embedding_model": embedding_model,
        "classes": class_nodes,
        "cwes": cwe_nodes,
        "cwe_to_classes": cwe_to_classes,
        "mapping_audit": mapping_audit,
        "hierarchy_edges": hierarchy_edges,
        "class_edges": class_edges,
        "entity_nodes": {},
        "entity_edges": [],
        "training_cwe_prior": {},
        "augmentation": {"source": "not_yet_augmented", "train_commit_count": 0},
    }


def _extract_entities(text: str, max_entities: int = 80) -> list[str]:
    """Conservative code-entity extraction for KG lookup (not a vulnerability detector)."""
    candidates = []
                               
    candidates.extend(re.findall(r"\b([A-Za-z_$][A-Za-z0-9_$]{2,})\s*(?=\()", text or ""))
                              
    candidates.extend(re.findall(r"(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+", text or ""))
                                             
    candidates.extend(re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]{3,}\b", text or ""))
    out, seen = [], set()
    for token in candidates:
        normalized = token.strip().strip("./").casefold()
        if len(normalized) < 3 or normalized in _STOP_ENTITIES or normalized.isdigit():
            continue
        if normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
        if len(out) >= max_entities:
            break
    return out


def _example_patch(ex: dict[str, Any], max_chars: int = 16000) -> str:
    parts = []
    if ex.get("commit_message"):
        parts.append("COMMIT MESSAGE\n" + ex["commit_message"])
    if ex.get("vulnerability_description"):
        parts.append("AVAILABLE ISSUE DESCRIPTION\n" + ex["vulnerability_description"])
    parts.append("COMMIT DIFF AND FILE CONTEXT\n" + str(ex.get("patch_text") or ex.get("input_patch") or ""))
    return "\n\n".join(parts)[:max_chars]


def _select_alternative_cwe(true_cwe: str, kg: dict[str, Any], train_rows: list[dict[str, Any]],
                       seed: int, example_id: str) -> str:
    true_classes = set(kg["cwe_to_classes"].get(true_cwe, []))
    true_path = next((x["true_path"] for x in train_rows if x["true_cwe"] == true_cwe), [])
    prior = Counter(x["true_cwe"] for x in train_rows if x["true_cwe"] != true_cwe)
    candidates = []
    cwe_paths = _enumerate_depth3_paths_from_edges(kg["hierarchy_edges"])
    for cwe, classes in kg["cwe_to_classes"].items():
        if cwe == true_cwe or cwe not in prior:
            continue
        overlap = len(true_classes & set(classes))
        shared_parent = 0
        for path in cwe_paths.get(cwe, []):
            if true_path and path[:2] == true_path[:2]:
                shared_parent = 1
                break
        if overlap or shared_parent:
            candidates.append((2 * shared_parent + overlap, prior[cwe], cwe))
    if not candidates:
        candidates = [(0, count, cwe) for cwe, count in prior.items()]
    if not candidates:
        raise ValueError("Cannot select a contrastive alternative CWE: the training split contains only one CWE")
    candidates.sort(key=lambda x: (-x[0], -x[1], x[2]))
                                                                                
    top_score = candidates[0][:2]
    tied = [x[2] for x in candidates if x[:2] == top_score]
    digest = int(hashlib.sha256(f"{seed}:{example_id}".encode()).hexdigest()[:12], 16)
    return tied[digest % len(tied)]


def _enumerate_depth3_paths_from_edges(edges: list[dict[str, Any]]) -> dict[str, list[list[str]]]:
    children = defaultdict(set)
    nodes = set()
    for edge in edges:
        if edge.get("relation") == "PARENT_OF":
            children[edge["source"]].add(edge["target"])
            nodes.add(edge["source"]); nodes.add(edge["target"])
    roots = [x for x in nodes if not any(x in ys for ys in children.values())]
    result = defaultdict(list)
    for root in roots:
        stack = [(root, [root])]
        while stack:
            node, path = stack.pop()
            if len(path) == 3:
                result[path[-1]].append(path)
            else:
                for child in children.get(node, ()):
                    stack.append((child, path + [child]))
    return dict(result)


def _deepseek_client(base_url: str, api_key_env: str):
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise RuntimeError("Install openai>=1.30 to call the DeepSeek API") from exc
    key = os.getenv(api_key_env)
    if not key:
        raise RuntimeError(f"Missing API key environment variable {api_key_env}")
    return OpenAI(api_key=key, base_url=base_url)


def _parse_json(raw: str) -> dict[str, Any]:
    if not raw:
        return {}
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip(), flags=re.I)
    match = re.search(r"\{.*\}", cleaned, flags=re.S)
    if not match:
        return {}
    try:
        obj = json.loads(match.group(0))
        return obj if isinstance(obj, dict) else {}
    except json.JSONDecodeError:
        return {}


def _api_usage(response) -> dict[str, Any]:
    usage = getattr(response, "usage", None)
    if usage is None:
        return {"prompt_tokens": None, "completion_tokens": None, "total_tokens": None}
    return {"prompt_tokens": getattr(usage, "prompt_tokens", None),
            "completion_tokens": getattr(usage, "completion_tokens", None),
            "total_tokens": getattr(usage, "total_tokens", None)}


def _api_call_cached(client, model: str, messages: list[dict[str, str]], cache_dir: str | Path,
                     parameters: dict[str, Any], refresh: bool = False) -> dict[str, Any]:
    payload = {"model": model, "messages": messages, "parameters": parameters, "base_url": str(getattr(client, "base_url", ""))}
    digest = _sha256_obj(payload)
    cache = Path(cache_dir) / f"{digest}.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    if cache.is_file() and not refresh:
        saved = _read_json(cache)
        saved["cache_hit"] = True
        return saved
    started = time.perf_counter()
    last_error = None
    for attempt in range(1, 4):
        try:
            response = client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=float(parameters.get("temperature", 0.0)),
                max_tokens=int(parameters.get("max_tokens", 1200)),
                response_format={"type": "json_object"},
            )
            raw = response.choices[0].message.content or ""
            result = {
                "response": raw,
                "usage": _api_usage(response),
                "requested_model": model,
                "served_model": getattr(response, "model", None),
                "elapsed_seconds": time.perf_counter() - started,
                "request_sha256": digest,
                "cache_hit": False,
                "attempts": attempt,
            }
            cache.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            return result
        except Exception as exc:
            last_error = repr(exc)
            if attempt < 3:
                time.sleep(2 ** (attempt - 1))
    raise RuntimeError(f"DeepSeek API request failed after 3 attempts: {last_error}")


def _class_context(kg: dict[str, Any], cwe: str) -> list[dict[str, str]]:
    return [{"name": name, "description": kg["classes"].get(name, {}).get("description", "")}
            for name in kg["cwe_to_classes"].get(cwe, [])]


def _teacher_preferred_messages(ex: dict[str, Any], true_cwe: str,
                            kg: dict[str, Any], max_input_chars: int) -> list[dict[str, str]]:
    true_meta = kg["cwes"].get(true_cwe, {})
    classes = _class_context(kg, true_cwe)
    system = (
        "You are the teacher model in the VulReaD security-reasoning distillation pipeline. "
        "Produce a concise, evidence-grounded vulnerability rationale, not hidden chain-of-thought. "
        "Return one valid JSON object only. Do not invent CVE identifiers, APIs, call paths, or code facts."
    )
    user = {
        "task": "Generate the KG-aligned preferred rationale and extract code entities for one commit-level security patch.",
        "input": _example_patch(ex, max_input_chars),
        "ground_truth_cwe_for_teacher_supervision": {
            "id": true_cwe, "name": true_meta.get("name", ""),
            "description": true_meta.get("text", ""), "depth3_path": ex["true_path"]},
        "allowed_abstraction_classes": classes,
        "instructions": [
            "Extract concrete entities visible in the patch/context: function names, variables, parameters, API calls, libraries, file/path names, and security-relevant operations.",
            "For every entity, provide a short evidence span copied or faithfully normalized from the input and one or more allowed abstraction class names.",
            "Explain the actual vulnerability mechanism and why the supplied true CWE is appropriate.",
            "Connect the entity, abstraction class, and true CWE explicitly (entity--class--CWE alignment).",
            "Do not use the alternative CWE to explain the preferred rationale.",
            "The rationale must be concise and supported by the provided commit patch; do not reveal hidden chain-of-thought."
        ],
        "required_json_schema": {
            "entities": [{"name": "string", "evidence": "string", "abstraction_classes": ["one of allowed class names"]}],
            "summary": "string",
            "preferred_rationale": "string",
            "reference_cwe_id": true_cwe,
        }
    }
    return [{"role": "system", "content": system},
            {"role": "user", "content": json.dumps(user, ensure_ascii=False)}]


def _teacher_alternative_messages(ex: dict[str, Any], true_cwe: str, alternative_cwe: str,
                             kg: dict[str, Any], entities: list[dict[str, Any]],
                             max_input_chars: int) -> list[dict[str, str]]:
    alternative_meta = kg["cwes"].get(alternative_cwe, {})
    alternative_classes = _class_context(kg, alternative_cwe)
    system = (
        "You are generating the non-preferred, alternative-CWE rationale for the VulReaD preference dataset. "
        "Return a JSON object only. Provide a concise interpretation of the supplied patch under the specified alternative CWE. Ground every statement in the patch and extracted entity evidence. "
        "Use only evidence present in the supplied patch. Do not invent APIs, entities, call paths, or code behavior."
    )
    user = {
        "task": "Generate a concise contrastive rationale that interprets the supplied patch in terms of the alternative CWE. Use the provided patch and entity evidence only.",
        "input": _example_patch(ex, max_input_chars),
        "reference_cwe_for_comparison": true_cwe,
        "alternative_target_cwe": {"id": alternative_cwe, "name": alternative_meta.get("name", ""),
                               "description": alternative_meta.get("text", "")},
        "KG_classes_for_alternative_cwe": alternative_classes,
        "entities_extracted_from_same_patch": entities,
        "instructions": [
            "Explain how the supplied patch features relate to the alternative CWE, using only entities and code facts present in the input. Do not add APIs, call paths, runtime behavior, or other details that are absent from the evidence.",
            "Reuse only entities that actually occur in the supplied patch; do not invent APIs or code facts.",
            "Return the supplied alternative CWE identifier in the designated JSON field. Keep the rationale focused on the patch evidence.",
            "Do not include the reference CWE identifier in the alternative-CWE rationale.",
        ],
        "required_json_schema": {"alternative_cwe_id": alternative_cwe, "alternative_rationale": "string"}
    }
    return [{"role": "system", "content": system},
            {"role": "user", "content": json.dumps(user, ensure_ascii=False)}]


def _validate_teacher_preferred(obj: dict[str, Any], true_cwe: str, class_names: set[str]) -> tuple[str, list[dict[str, Any]], str]:
    rationale = str(obj.get("preferred_rationale") or obj.get("rationale") or "").strip()
    summary = str(obj.get("summary") or "").strip()
    claimed = str(obj.get("reference_cwe_id") or obj.get("cwe_id") or "").upper().strip()
    if claimed != true_cwe or len(rationale) < 40:
        raise ValueError("Teacher preferred rationale does not match the reference CWE or is too short")
    entities = obj.get("entities")
    if not isinstance(entities, list):
        raise ValueError("Teacher preferred response lacks an entities list")
    clean = []
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        name = str(ent.get("name") or "").strip().casefold()
        evidence = str(ent.get("evidence") or "").strip()
        raw_classes = ent.get("abstraction_classes", ent.get("classes", []))
        if isinstance(raw_classes, str):
            raw_classes = [raw_classes]
        mapped = [str(x).strip() for x in raw_classes if str(x).strip() in class_names] if isinstance(raw_classes, list) else []
        if name and evidence and mapped:
            clean.append({"name": name, "evidence": evidence[:500], "abstraction_classes": sorted(set(mapped))})
    if not clean:
        raise ValueError("Teacher preferred response contains no entities aligned to the supplied 13 classes")
    return rationale, clean, summary


def _validate_teacher_alternative(obj: dict[str, Any], alternative_cwe: str, true_cwe: str) -> str:
    claimed = str(obj.get("alternative_cwe_id") or obj.get("cwe_id") or "").upper().strip()
    rationale = str(obj.get("alternative_rationale") or obj.get("rationale") or "").strip()
    if claimed != alternative_cwe or len(rationale) < 30:
        raise ValueError("Teacher alternative rationale does not match the supplied alternative CWE or is too short")
    if re.search(rf"(?<![A-Z0-9]){re.escape(true_cwe)}(?!\d)", rationale.upper()):
        raise ValueError("Alternative-CWE rationale contains the reference CWE identifier")
    return rationale


def _augment_kg_from_training(kg: dict[str, Any], annotations: list[dict[str, Any]]) -> dict[str, Any]:
    entity_nodes = {}
    edges = []
    for row in annotations:
        key = row["example_id"]
        cwe = row["true_cwe"]
        for ent in row["entities"]:
            name = ent["name"].casefold()
            node = entity_nodes.setdefault(name, {"name": name, "support_count": 0,
                "commit_keys": [], "class_counts": {}, "cwe_counts": {}, "evidence_examples": []})
            node["support_count"] += 1
            if key not in node["commit_keys"]:
                node["commit_keys"].append(key)
            node["cwe_counts"][cwe] = node["cwe_counts"].get(cwe, 0) + 1
            for class_name in ent["abstraction_classes"]:
                node["class_counts"][class_name] = node["class_counts"].get(class_name, 0) + 1
                edges.append({"source": name, "relation": "ENTITY_SUPPORTS_CLASS", "target": class_name,
                              "commit_key": key, "evidence": ent["evidence"]})
            edges.append({"source": name, "relation": "ENTITY_ASSOCIATED_WITH_CWE", "target": cwe,
                          "commit_key": key, "evidence": ent["evidence"]})
            if len(node["evidence_examples"]) < 5:
                node["evidence_examples"].append({"commit_key": key, "evidence": ent["evidence"]})
    for node in entity_nodes.values():
        node["commit_keys"] = sorted(set(node["commit_keys"]))
    prior = Counter(row["true_cwe"] for row in annotations)
    prior_commit_keys = defaultdict(list)
    for row in annotations:
        prior_commit_keys[row["true_cwe"]].append(row["example_id"])
    kg["entity_nodes"] = entity_nodes
    kg["entity_edges"] = edges
    kg["training_cwe_prior"] = dict(prior)
    kg["training_cwe_commit_keys"] = {k: sorted(set(v)) for k, v in prior_commit_keys.items()}
    kg["augmentation"] = {"source": "teacher-generated TRAIN rationales only",
                          "train_commit_count": len(annotations),
                          "entity_node_count": len(entity_nodes),
                          "entity_edge_count": len(edges),
                          "cooccurrence_support_count": sum(x["support_count"] for x in entity_nodes.values())}
    return kg


def _retrieve_kg(kg: dict[str, Any], example: dict[str, Any], top_k: int = 12,
                 exclude_commit_key: str | None = None) -> dict[str, Any]:
    patch = _example_patch(example)
    query_entities = _extract_entities(patch)
    scores = Counter()
    matched_entities = []
    prior = Counter(kg.get("training_cwe_prior", {}))
    total_docs = max(1, int(kg.get("augmentation", {}).get("train_commit_count", 1)))
    for entity in query_entities:
        node = kg.get("entity_nodes", {}).get(entity)
        if not node:
            continue
        count_docs = len(node.get("commit_keys", []))
        if exclude_commit_key:
            count_docs = sum(1 for x in node.get("commit_keys", []) if x != exclude_commit_key)
        if count_docs <= 0:
            continue
        idf = math.log(1.0 + total_docs / (1.0 + count_docs))
        matched_entities.append({"entity": entity, "support_count": count_docs})
        for cwe, count in node.get("cwe_counts", {}).items():
            if exclude_commit_key and exclude_commit_key in node.get("commit_keys", []):
                                                                                                  
                count = sum(1 for k in node.get("commit_keys", []) if k != exclude_commit_key and k in node.get("commit_keys", []))
                                                                                              
                count = sum(1 for edge in kg.get("entity_edges", [])
                            if edge.get("source") == entity and edge.get("target") == cwe
                            and edge.get("relation") == "ENTITY_ASSOCIATED_WITH_CWE"
                            and edge.get("commit_key") != exclude_commit_key)
            scores[cwe] += float(count) * idf
    if not scores:
        prior_keys = kg.get("training_cwe_commit_keys", {})
        for cwe, count in prior.items():
            if exclude_commit_key and exclude_commit_key in prior_keys.get(cwe, []):
                count = max(0, count - 1)
            if count > 0:
                scores[cwe] = float(count) / max(1, total_docs)
    ranked = [cwe for cwe, _ in scores.most_common(top_k)]
    candidates = []
    for cwe in ranked:
        if cwe not in kg.get("cwes", {}):
            continue
        classes = _class_context(kg, cwe)
        candidates.append({"cwe_id": cwe,
                           "name": kg["cwes"][cwe].get("name", ""),
                           "description": kg["cwes"][cwe].get("text", ""),
                           "abstraction_classes": classes,
                           "training_support_score": round(float(scores[cwe]), 6)})
    return {"query_entities": query_entities[:80], "matched_entities": matched_entities[:80],
            "candidate_cwes": candidates, "candidate_ids": [x["cwe_id"] for x in candidates]}


def _student_prompt(example: dict[str, Any], kg: dict[str, Any], top_k: int,
                    exclude_commit_key: str | None = None,
                    retrieved_context: dict[str, Any] | None = None,
                    max_patch_chars: int = 16000) -> str:
    retrieved = retrieved_context or _retrieve_kg(kg, example, top_k=top_k, exclude_commit_key=exclude_commit_key)
    return (
        "You are a student model trained with VulReaD's KG-grounded preferred/alternative-CWE rationale preference objective. "
        "Analyze the commit patch and use the retrieved security KG as semantic guidance. "
        "Predict one valid terminal depth-3 CWE, using retrieved candidates as guidance rather than a closed label set. Do not invent identifiers. "
        "Return JSON only with keys cwe_id, rationale, entity_class_cwe_alignment, confidence.\n\n"
        "RETRIEVED TRAINING-ONLY SECURITY KG CONTEXT:\n" +
        json.dumps(retrieved, ensure_ascii=False) +
        "\n\nTARGET COMMIT PATCH (CVE/CWE identifiers sanitized):\n" + _example_patch(example, max_patch_chars) +
        "\n\nOUTPUT REQUIREMENTS: cwe_id must be one of candidate_ids; rationale must explain the root cause using patch evidence; "
        "entity_class_cwe_alignment must list observed entity, abstraction class, and chosen CWE; confidence must be a number in [0,1]."
    )


def _prepare(args):
    classes = _load_abstraction_schema(args.abstraction_classes_json)
    train, validation, test, children, cwe_text, path_by_leaf, split_stats = _load_protocol(
        args.data_dir, args.dataset, args.taxonomy_csv, args.run_config, args.benchmark_manifest)
    kg = _build_base_kg(args.taxonomy_csv, classes, children, cwe_text,
                        args.embedding_model, args.embedding_device)
    out = Path(args.out)
    prepared = out / "prepared"
    prepared.mkdir(parents=True, exist_ok=True)
    for split, rows in (("train", train), ("validation", validation), ("test", test)):
        _write_jsonl(prepared / f"{split}.jsonl", rows)
    _write_json(prepared / "path_by_leaf.json", path_by_leaf)
    _write_json(prepared / "cwe_children.json", {k: sorted(v) for k, v in children.items()})
    _write_json(prepared / "abstraction_classes.json", {"classes": classes})
    _write_json(out / "vulread_kg_base.json", kg)
    manifest = {
        "method": "VulReaD commit-level adaptation",
        "script": Path(__file__).name, "script_sha256": _sha256_file(__file__),
        "dataset": args.dataset, "dataset_statistics": split_stats,
        "abstraction_schema_path": str(Path(args.abstraction_classes_json).resolve()),
        "abstraction_schema_sha256": _sha256_file(args.abstraction_classes_json),
        "taxonomy_csv": str(Path(args.taxonomy_csv).resolve()),
        "taxonomy_csv_sha256": _sha256_file(args.taxonomy_csv),
        "embedding_model": args.embedding_model,
        "split_keys": split_stats["selected_commit_keys"],
        "test_partition_used_for_kg_or_distillation": False,
        "model_roles": {"teacher": "DeepSeek-V4-Flash API by default", "student": "configured by the train and infer commands"},
        "fidelity_note": "Method-faithful adaptation of VulReaD's three stages to CWEMap commit-level inputs. Exact original 13-class schema is required as input; student is local open-weight because API-only models cannot be QLoRA/ORPO fine-tuned.",
    }
    _write_json(out / "vulread_manifest.json", manifest)
    print(json.dumps({"prepared": str(prepared), "train": len(train), "validation": len(validation),
                      "test": len(test), "classes": len(classes), "kg_cwes": len(kg["cwes"])}, indent=2))


def _distill(args):
    out = Path(args.out)
    prepared = Path(args.prepared_dir)
    train = _read_jsonl(prepared / "train.jsonl")
    validation = _read_jsonl(prepared / "validation.jsonl")
    kg = _read_json(out / "vulread_kg_base.json")
    class_schema = _read_json(prepared / "abstraction_classes.json")["classes"]
    class_names = {x["name"] for x in class_schema}
    client = _deepseek_client(args.api_base_url, args.api_key_env)
    cache_dir = out / "teacher_cache"
    annotations = []
    distill_rows = {"train": [], "validation": []}
    train_prior = Counter(x["true_cwe"] for x in train)
    for split, rows in (("train", train), ("validation", validation)):
        if split == "validation" and not args.distill_validation:
            continue
        for i, ex in enumerate(rows, 1):
            alternative_cwe = _select_alternative_cwe(ex["true_cwe"], kg, train, args.seed, ex["commit_key"])
            preferred_messages = _teacher_preferred_messages(ex, ex["true_cwe"], kg, args.max_input_chars)
            preferred_cache = _api_call_cached(client, args.teacher_model, preferred_messages, cache_dir / split,
                {"temperature": args.temperature, "max_tokens": args.max_output_tokens, "stage": "preferred_rationale"}, args.refresh_cache)
            preferred_obj = _parse_json(preferred_cache["response"])
            allowed_true_classes = set(kg["cwe_to_classes"].get(ex["true_cwe"], []))
            preferred_rationale, entities, summary = _validate_teacher_preferred(preferred_obj, ex["true_cwe"], allowed_true_classes)
            alternative_messages = _teacher_alternative_messages(ex, ex["true_cwe"], alternative_cwe, kg, entities, args.max_input_chars)
            alternative_cache = _api_call_cached(client, args.teacher_model, alternative_messages, cache_dir / split,
                {"temperature": args.temperature, "max_tokens": args.max_output_tokens, "stage": "alternative_cwe_contrastive"}, args.refresh_cache)
            alternative_obj = _parse_json(alternative_cache["response"])
            alternative_rationale = _validate_teacher_alternative(alternative_obj, alternative_cwe, ex["true_cwe"])
            annotation = {"example_id": ex["commit_key"], "true_cwe": ex["true_cwe"],
                          "alternative_cwe": alternative_cwe, "entities": entities,
                          "preferred_rationale": preferred_rationale, "alternative_rationale": alternative_rationale,
                          "summary": summary,
                          "teacher_requested_model": args.teacher_model,
                          "teacher_served_models": sorted({str(preferred_cache.get("served_model")), str(alternative_cache.get("served_model"))}),
                          "preferred_usage": preferred_cache.get("usage", {}), "alternative_usage": alternative_cache.get("usage", {}),
                          "preferred_cache_hit": preferred_cache.get("cache_hit"), "alternative_cache_hit": alternative_cache.get("cache_hit")}
                                                                         
            distill_rows[split].append({**annotation, "_example": ex})
            if split == "train":
                annotations.append(annotation)
            if i % args.log_every == 0 or i == len(rows):
                print(f"[{split}] distilled {i}/{len(rows)}")
                                                                                                
    kg = _augment_kg_from_training(kg, annotations)
    _write_json(out / "vulread_kg_augmented.json", kg)
    for split in ("train", "validation"):
        final_rows = []
        for row in distill_rows[split]:
            ex = row.pop("_example")
                                                                                         
                                                                                      
            exclude = ex["commit_key"] if split == "train" else None
            prompt = _student_prompt(ex, kg, args.top_k, exclude_commit_key=exclude)
            final_rows.append({"example_id": row["example_id"], "commit_key": row["example_id"],
                "true_cwe": row["true_cwe"], "true_path": ex["true_path"],
                "alternative_cwe": row["alternative_cwe"], "prompt": prompt,
                "chosen": json.dumps({"cwe_id": row["true_cwe"], "rationale": row["preferred_rationale"],
                    "entity_class_cwe_alignment": row["entities"], "confidence": None}, ensure_ascii=False),
                "rejected": json.dumps({"cwe_id": row["alternative_cwe"], "rationale": row["alternative_rationale"],
                    "entity_class_cwe_alignment": [], "confidence": None}, ensure_ascii=False),
                "entities": row["entities"], "summary": row["summary"],
                "teacher_requested_model": row["teacher_requested_model"],
                "teacher_served_models": row["teacher_served_models"],
                "preferred_usage": row["preferred_usage"], "alternative_usage": row["alternative_usage"],
                "preferred_cache_hit": row["preferred_cache_hit"], "alternative_cache_hit": row["alternative_cache_hit"]})
        _write_jsonl(out / f"preference_{split}.jsonl", final_rows)
    def aggregate_usage(rows):
        totals = Counter()
        for row in rows:
            for role in ("preferred", "alternative"):
                for key, value in (row.get(role + "_usage") or {}).items():
                    if isinstance(value, (int, float)):
                        totals["logical_" + key] += value
                        if not row.get(role + "_cache_hit"):
                            totals["live_" + key] += value
        return dict(totals)
    teacher_usage = {split: aggregate_usage(rows) for split, rows in distill_rows.items()}
    _write_json(out / "distillation_statistics.json", {
        "train_preference_pairs": len(distill_rows["train"]),
        "validation_preference_pairs": len(distill_rows["validation"]),
        "train_only_kg_augmentation": True,
        "kg_entity_nodes": len(kg["entity_nodes"]), "kg_entity_edges": len(kg["entity_edges"]),
        "teacher_requested_model": args.teacher_model,
        "teacher_served_models": sorted({m for row in annotations for m in row["teacher_served_models"]}),
        "train_teacher_prompt_tokens": teacher_usage["train"].get("logical_prompt_tokens"),
        "train_teacher_completion_tokens": teacher_usage["train"].get("logical_completion_tokens"),
        "teacher_usage": teacher_usage,
        "teacher_input_price_per_million": args.input_price_per_million,
        "teacher_output_price_per_million": args.output_price_per_million,
        "teacher_estimated_cost_usd": {split: (usage.get("logical_prompt_tokens", 0)*args.input_price_per_million + usage.get("logical_completion_tokens", 0)*args.output_price_per_million)/1_000_000 if args.input_price_per_million is not None and args.output_price_per_million is not None and "logical_prompt_tokens" in usage and "logical_completion_tokens" in usage else None for split, usage in teacher_usage.items()},
        "test_examples_sent_to_teacher": 0,
        "validation_used_to_augment_kg": False,
    })
    print("Distillation complete. Train pairs:", len(distill_rows["train"]),
          "Validation pairs:", len(distill_rows["validation"]))


def _seed_everything(seed: int):
    random.seed(seed)
    try:
        import numpy as np
        np.random.seed(seed)
    except Exception:
        pass
    try:
        import torch
        torch.manual_seed(seed)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(seed)
    except Exception:
        pass


def _load_qlora_model(model_name: str, lora_rank: int, lora_alpha: int,
                      lora_dropout: float, fp16: bool):
    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
        from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    except ImportError as exc:
        raise RuntimeError("QLoRA requires torch, transformers, peft, and bitsandbytes") from exc
    if not torch.cuda.is_available():
        raise RuntimeError("QLoRA 4-bit training requires a CUDA GPU; use a Linux/CUDA environment with bitsandbytes")
    compute_dtype = torch.float16 if fp16 else torch.bfloat16
    quant_config = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=compute_dtype)
    tokenizer = AutoTokenizer.from_pretrained(model_name, trust_remote_code=True, use_fast=True)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    model = AutoModelForCausalLM.from_pretrained(model_name, quantization_config=quant_config,
        torch_dtype=compute_dtype, device_map="auto", trust_remote_code=True)
    model.config.use_cache = False
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    available = {name.split(".")[-1] for name, _ in model.named_modules()}
    candidates = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]
    target_modules = [x for x in candidates if x in available]
    if not target_modules:
        raise RuntimeError("Could not identify attention/MLP projection modules for LoRA; specify a supported causal LM")
    lora = LoraConfig(r=lora_rank, lora_alpha=lora_alpha, lora_dropout=lora_dropout,
                      bias="none", task_type="CAUSAL_LM", target_modules=target_modules)
    model = get_peft_model(model, lora)
    model.print_trainable_parameters()
    return model, tokenizer, target_modules


def _encode_completion(tokenizer, prompt: str, completion: str, max_length: int):
    formatted = _format_inference_prompt(tokenizer, prompt)
    completion_ids = tokenizer(completion, add_special_tokens=False, truncation=False,
                              return_attention_mask=False)["input_ids"]
    eos = tokenizer.eos_token_id
    if eos is not None:
        completion_ids = completion_ids + [eos]
    if not completion_ids or len(completion_ids) >= max_length:
        raise ValueError("Completion exceeds the sequence limit; increase --max-length")
    prompt_budget = min(max_length - len(completion_ids), max(1, int(max_length * 0.65)))
    tokenizer.truncation_side = "left"
    prompt_ids = tokenizer(formatted, add_special_tokens=False, truncation=True,
                           max_length=prompt_budget, return_attention_mask=False)["input_ids"]
    input_ids = prompt_ids + completion_ids
    labels = [-100] * len(prompt_ids) + completion_ids
    return input_ids, labels


def _collate_pairs(batch, tokenizer, max_length: int, device):
    import torch
    chosen, rejected = [], []
    for row in batch:
        chosen.append(_encode_completion(tokenizer, row["prompt"], row["chosen"], max_length))
        rejected.append(_encode_completion(tokenizer, row["prompt"], row["rejected"], max_length))
    pad_id = tokenizer.pad_token_id
    def pack(items):
        max_len = max(len(x[0]) for x in items)
        ids = torch.full((len(items), max_len), pad_id, dtype=torch.long)
        mask = torch.zeros((len(items), max_len), dtype=torch.long)
        labels = torch.full((len(items), max_len), -100, dtype=torch.long)
        for i, (seq, lab) in enumerate(items):
            ids[i, :len(seq)] = torch.tensor(seq, dtype=torch.long)
            mask[i, :len(seq)] = 1
            labels[i, :len(lab)] = torch.tensor(lab, dtype=torch.long)
        return {"input_ids": ids.to(device), "attention_mask": mask.to(device), "labels": labels.to(device)}
    return pack(chosen), pack(rejected)


def _sequence_logps(logits, labels):
    import torch
    import torch.nn.functional as F
    shift_logits = logits[:, :-1, :].contiguous()
    shift_labels = labels[:, 1:].contiguous()
    mask = shift_labels.ne(-100)
    safe_labels = shift_labels.masked_fill(~mask, 0)
    token_logps = F.log_softmax(shift_logits.float(), dim=-1).gather(-1, safe_labels.unsqueeze(-1)).squeeze(-1)
    token_logps = token_logps * mask
    seq_logps = token_logps.sum(dim=-1) / mask.sum(dim=-1).clamp_min(1)
    nll = -token_logps.sum() / mask.sum().clamp_min(1)
    return seq_logps, nll


def _log1mexp(x):
    import torch
    cutoff = -math.log(2.0)
    return torch.where(x < cutoff, torch.log1p(-torch.exp(x)), torch.log(-torch.expm1(x)))


def _orpo_loss(model, chosen_batch, rejected_batch, beta: float):
    import torch
    chosen_out = model(input_ids=chosen_batch["input_ids"], attention_mask=chosen_batch["attention_mask"], use_cache=False)
    rejected_out = model(input_ids=rejected_batch["input_ids"], attention_mask=rejected_batch["attention_mask"], use_cache=False)
    chosen_logps, sft_loss = _sequence_logps(chosen_out.logits, chosen_batch["labels"])
    rejected_logps, _ = _sequence_logps(rejected_out.logits, rejected_batch["labels"])
    chosen_log_odds = chosen_logps - _log1mexp(chosen_logps.clamp(max=-1e-6))
    rejected_log_odds = rejected_logps - _log1mexp(rejected_logps.clamp(max=-1e-6))
    odds_loss = -torch.nn.functional.logsigmoid(chosen_log_odds - rejected_log_odds).mean()
    loss = sft_loss + beta * odds_loss
    return loss, {"sft_loss": float(sft_loss.detach().cpu()),
                  "odds_loss": float(odds_loss.detach().cpu()),
                  "chosen_logp_mean": float(chosen_logps.detach().mean().cpu()),
                  "rejected_logp_mean": float(rejected_logps.detach().mean().cpu())}


def _resolve_accumulation(args):
    if args.per_device_batch_size < 1 or args.effective_batch_size < 1:
        raise ValueError("Batch sizes must be positive")
    if args.effective_batch_size < args.per_device_batch_size:
        raise ValueError("effective_batch_size must be at least per_device_batch_size")
    if args.effective_batch_size % args.per_device_batch_size:
        raise ValueError("effective_batch_size must be divisible by per_device_batch_size")
    requested = args.effective_batch_size
    expected = requested // args.per_device_batch_size
    if args.gradient_accumulation_steps != expected:
        print(f"Using gradient_accumulation_steps={expected} to obtain the requested effective batch size {requested}")
    args.gradient_accumulation_steps = expected
    return requested


def _train(args):
    import torch
    from torch.utils.data import DataLoader
    _seed_everything(args.seed)
    out = Path(args.out)
    train_rows = _read_jsonl(out / "preference_train.jsonl")
    val_path = out / "preference_validation.jsonl"
    val_rows = _read_jsonl(val_path) if val_path.is_file() else []
    if not train_rows:
        raise ValueError("No preference_train.jsonl found; run the distill stage first")
    requested_effective_batch_size = _resolve_accumulation(args)
    model, tokenizer, target_modules = _load_qlora_model(args.student_model, args.lora_rank,
        args.lora_alpha, args.lora_dropout, args.fp16)
    optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.learning_rate)
                                                                            
                                                                               
    loader = DataLoader(train_rows, batch_size=args.per_device_batch_size, shuffle=True,
                        collate_fn=lambda b: b)
    total_steps = max(1, math.ceil(len(loader) / args.gradient_accumulation_steps) * args.epochs)
    warmup_steps = int(total_steps * args.warmup_ratio)
    def lr_scale(step):
        if step < warmup_steps and warmup_steps > 0:
            return max(1e-6, step / warmup_steps)
        return max(0.0, (total_steps - step) / max(1, total_steps - warmup_steps))
    scheduler = torch.optim.lr_scheduler.LambdaLR(optimizer, lr_scale)
    train_device = model.get_input_embeddings().weight.device
    best_val, global_step = float("inf"), 0
    adapter_dir = out / "student_adapter"
    training_log = []
    for epoch in range(1, args.epochs + 1):
        model.train(); optimizer.zero_grad(set_to_none=True)
        epoch_losses = []
        for step, batch in enumerate(loader, 1):
            chosen, rejected = _collate_pairs(batch, tokenizer, args.max_length, train_device)
            loss, parts = _orpo_loss(model, chosen, rejected, args.orpo_beta)
            remainder = len(loader) % args.gradient_accumulation_steps
            is_final_partial_group = remainder > 0 and step > (len(loader) - remainder)
            accumulation_divisor = remainder if is_final_partial_group else args.gradient_accumulation_steps
            (loss / accumulation_divisor).backward()
            epoch_losses.append(float(loss.detach().cpu()))
            if step % args.gradient_accumulation_steps == 0 or step == len(loader):
                torch.nn.utils.clip_grad_norm_([p for p in model.parameters() if p.requires_grad], 1.0)
                optimizer.step(); scheduler.step(); optimizer.zero_grad(set_to_none=True)
                global_step += 1
            if step % args.log_every == 0 or step == len(loader):
                print(f"epoch={epoch} step={step}/{len(loader)} loss={float(loss.detach().cpu()):.5f} "
                      f"sft={parts['sft_loss']:.5f} orpo={parts['odds_loss']:.5f}")
        train_loss = sum(epoch_losses) / max(1, len(epoch_losses))
        val_loss = None
        if val_rows:
            model.eval(); vals = []
            with torch.no_grad():
                val_loader = DataLoader(val_rows, batch_size=args.per_device_batch_size, shuffle=False,
                                        collate_fn=lambda b: b)
                for batch in val_loader:
                    chosen, rejected = _collate_pairs(batch, tokenizer, args.max_length, train_device)
                    loss, _ = _orpo_loss(model, chosen, rejected, args.orpo_beta)
                    vals.append(float(loss.detach().cpu()))
            val_loss = sum(vals) / max(1, len(vals))
        score = val_loss if val_loss is not None else train_loss
        epoch_row = {"epoch": epoch, "train_orpo_loss": train_loss, "validation_orpo_loss": val_loss,
                     "global_step": global_step, "learning_rate": scheduler.get_last_lr()[0]}
        training_log.append(epoch_row)
        print(json.dumps(epoch_row))
        if not math.isfinite(score):
            raise RuntimeError("Non-finite training or validation loss")
        if score < best_val:
            best_val = score
            adapter_dir.mkdir(parents=True, exist_ok=True)
            model.save_pretrained(adapter_dir)
            tokenizer.save_pretrained(adapter_dir)
            _write_json(out / "best_student_checkpoint.json", {"epoch": epoch, "selection_metric": "validation_orpo_loss" if val_loss is not None else "train_orpo_loss", "best_loss": best_val})
    _write_json(out / "student_training_log.json", training_log)
    _write_json(out / "student_training_config.json", {
        "student_base_model": args.student_model,
        "teacher_model": _read_json(out / "distillation_statistics.json").get("teacher_requested_model"),
        "quantization": "4-bit NF4 double quantization",
        "qlora": {"rank": args.lora_rank, "alpha": args.lora_alpha, "dropout": args.lora_dropout,
                  "target_modules": target_modules},
        "optimizer": "AdamW", "learning_rate": args.learning_rate,
        "effective_batch_size": args.effective_batch_size,
        "requested_effective_batch_size": requested_effective_batch_size,
        "per_device_batch_size": args.per_device_batch_size,
        "gradient_accumulation_steps": args.gradient_accumulation_steps,
        "epochs": args.epochs, "max_sequence_length": args.max_length,
        "fp16": args.fp16, "orpo_beta": args.orpo_beta,
        "seed": args.seed, "train_pairs": len(train_rows), "validation_pairs": len(val_rows),
        "training_objective": "SFT(preferred rationale) + beta * ORPO odds-ratio loss(chosen reference-CWE rationale > rejected alternative-CWE rationale)",
    })
    print("Saved best QLoRA adapter:", adapter_dir)


def _load_student_for_inference(student_model: str, adapter_dir: str | Path, fp16: bool = True):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from peft import PeftModel
    compute_dtype = torch.float16 if fp16 else torch.bfloat16
    quant_config = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=compute_dtype)
    tokenizer = AutoTokenizer.from_pretrained(adapter_dir, trust_remote_code=True, use_fast=True)
    tokenizer.truncation_side = "left"
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    base = AutoModelForCausalLM.from_pretrained(student_model, quantization_config=quant_config,
        torch_dtype=compute_dtype, device_map="auto", trust_remote_code=True)
    model = PeftModel.from_pretrained(base, adapter_dir)
    model.eval()
    return model, tokenizer


def _format_inference_prompt(tokenizer, prompt: str) -> str:
    messages = [{"role": "system", "content": "You are a security vulnerability reasoning student trained with VulReaD KG-guided preference optimization. Return only the required JSON."},
                {"role": "user", "content": prompt}]
    try:
        return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    except Exception:
        return messages[0]["content"] + "\n\n" + messages[1]["content"] + "\n\nJSON response:"


def _make_prediction(example: dict[str, Any], pred_path: list[str], children: dict[str, set[str]], extra=None):
    valid_path = list(pred_path) if _path_is_valid(pred_path, children) else []
    pred_leaf = valid_path[-1] if valid_path else "NO_PREDICTION"
    row = {
        "example_id": example["example_id"],
        "commit_key": example["commit_key"],
        "key": example["commit_key"],
        "commit_sha": example["commit_sha"],
        "true_cwe": example["true_cwe"],
        "pred_cwe": pred_leaf,
        "true_path": example["true_path"],
        "ground_truth": example["true_path"],
        "pred_path": valid_path,
        "prediction": valid_path,
        "correct": int(bool(valid_path) and valid_path == example["true_path"]),
    }
    if extra:
        row.update(extra)
    return row


def _deployment_info(args):
    out = Path(args.out)
    config = _read_json(out / "student_training_config.json")
    info = {
        "student_base_model": config["student_base_model"],
        "adapter_sha256": adapter_fingerprint(out / "student_adapter"),
        "served_model_id": None,
        "base_url": None,
        "context_window": None,
        "input_price_per_million": None,
        "output_price_per_million": None,
        "price_source": None,
    }
    target = out / "student_deployment_template.json"
    _write_json(target, info)
    print(f"Complete the deployment metadata using the deployed trained adapter and provider's actual rates: {target}")


def _infer(args):
    out = Path(args.out)
    prepared = Path(args.prepared_dir)
    split = args.split
    examples = _read_jsonl(prepared / f"{split}.jsonl")
    if not examples:
        raise ValueError(f"No evaluation examples in {split}")
    kg = _read_json(out / "vulread_kg_augmented.json")
    path_by_leaf = _read_json(prepared / "path_by_leaf.json")
    children = {k: set(v) for k, v in _read_json(prepared / "cwe_children.json").items()}
    training = _read_json(out / "student_training_config.json")
    if training["student_base_model"] != args.student_model:
        raise ValueError("Inference student must match the trained adapter base model")
    backend = args.inference_backend
    adapter_dir = out / "student_adapter"
    manifest = None
    if backend == "api":
        from transformers import AutoTokenizer
        manifest = load_deployment_manifest(args.api_deployment_manifest, out, args.student_model,
                                             training.get("teacher_model"))
        tokenizer = AutoTokenizer.from_pretrained(adapter_dir, trust_remote_code=True, use_fast=True)
        client = make_student_api_client(manifest, args.api_key_env)
        declared = manifest["context_window"]
        if args.model_context_limit is not None:
            declared = min(declared, args.model_context_limit)
        context = effective_context(None, tokenizer, declared)
    else:
        import torch
        if args.api_deployment_manifest:
            raise ValueError("Use --inference-backend api for a deployment manifest")
        model, tokenizer = _load_student_for_inference(args.student_model, adapter_dir, fp16=args.fp16)
        device = model.get_input_embeddings().weight.device
        context = effective_context(model, tokenizer, args.model_context_limit)
    input_limit = effective_input_limit(args.max_input_tokens, args.max_new_tokens, context)
    configuration = {
        "student_base_model": args.student_model,
        "requested_max_input_tokens": args.max_input_tokens,
        "effective_max_input_tokens": input_limit,
        "max_new_tokens": args.max_new_tokens,
        "effective_context_window": context,
        "max_inference_patch_chars": args.max_inference_patch_chars,
        "top_k": args.top_k,
        "deployment": manifest,
    }
    predictions = []
    for i, ex in enumerate(examples, 1):
        patch_started = time.perf_counter()
        retrieved = _retrieve_kg(kg, ex, top_k=args.top_k)
        prompt = _student_prompt(ex, kg, args.top_k, retrieved_context=retrieved,
                                 max_patch_chars=args.max_inference_patch_chars)
        formatted = _format_inference_prompt(tokenizer, prompt)
        ids, original_count = bounded_prompt_ids(tokenizer, formatted, input_limit)
        generation_started = time.perf_counter()
        if backend == "api":
            completion, accounting = api_generate(client, manifest, ids, args.max_new_tokens, context)
        else:
            input_ids = torch.tensor([ids], dtype=torch.long, device=device)
            attention_mask = torch.ones_like(input_ids)
            with torch.no_grad():
                generated = model.generate(input_ids=input_ids, attention_mask=attention_mask,
                    max_new_tokens=args.max_new_tokens, do_sample=False, num_beams=1,
                    pad_token_id=tokenizer.pad_token_id, eos_token_id=tokenizer.eos_token_id)
            output_ids = generated[0][len(ids):]
            completion = tokenizer.decode(output_ids, skip_special_tokens=True)
            accounting = {"prompt_tokens": len(ids), "completion_tokens": len(output_ids),
                "total_tokens": len(ids) + len(output_ids), "online_api_requests": 0,
                "estimated_online_api_cost_usd": 0.0,
                "token_usage_source": "local_tokenizer_and_generated_token_ids",
                "served_model_id": args.student_model}
        generation_elapsed = time.perf_counter() - generation_started
        obj = _parse_json(completion)
        leaf = str(obj.get("cwe_id") or obj.get("predicted_cwe") or "").upper().strip()
        if not _CWE_RE.fullmatch(leaf):
            leaf = ""
        path = path_by_leaf.get(leaf, []) if leaf else []
        if not _path_is_valid(path, children):
            path = []
        pred = _make_prediction(ex, path, children, {
            "method": "VulReaD KG-guided QLoRA-ORPO student",
            "inference_backend": backend,
            "reasoning": obj.get("rationale") or obj.get("reasoning"),
            "entity_class_cwe_alignment": obj.get("entity_class_cwe_alignment", []),
            "confidence": obj.get("confidence"),
            "retrieved_entities": retrieved["matched_entities"],
            "candidate_cwes": retrieved["candidate_ids"],
            "generation_seconds": generation_elapsed,
            "untruncated_prompt_tokens": original_count,
            "prompt_truncated": original_count > len(ids),
            "inference_seconds": time.perf_counter() - patch_started,
            "timing_scope": "KG retrieval, prompt preparation, tokenization, generation or API request, and response parsing; excludes model loading",
            "abstention_reason": None if path else "student output was invalid or lacked a valid depth-3 path",
            **accounting,
        })
        predictions.append(pred)
        if i % args.log_every == 0 or i == len(examples):
            print(f"[{split}] inferred {i}/{len(examples)}")
    resource = summarize_inference(predictions, backend, configuration)
    metrics = _metrics(predictions)
    _write_json(out / f"{split}_predictions.json", predictions)
    _write_json(out / f"{split}_metrics.json", metrics)
    usage = _read_json(out / "distillation_statistics.json")
    resource["offline_teacher_distillation"] = {
        "teacher_usage": usage.get("teacher_usage", {}),
        "teacher_estimated_cost_usd": usage.get("teacher_estimated_cost_usd", {}),
        "teacher_requested_model": usage.get("teacher_requested_model"),
    }
    resource_path = out / "resource_usage.json"
    resource_data = _read_json(resource_path) if resource_path.is_file() else {}
    resource_data[split] = resource
    _write_json(resource_path, resource_data)
    _write_json(out / f"{split}_inference_config.json", configuration)
    _write_json(out / f"{split}_efficiency.json", {
        "approach": "VulReaD", "split": split, "backend": backend,
        "patch_count": resource["evaluated_patches"],
        "time_seconds_per_patch": resource["mean_end_to_end_seconds_per_patch"],
        "tokens_per_patch": resource["mean_online_tokens_per_patch"],
        "api_cost_usd_per_patch": resource["mean_estimated_online_api_cost_usd_per_patch"],
        "cost_scope": resource["cost_scope"],
        "configuration": configuration,
    })
    print(json.dumps({"split": split, "metrics": metrics, "efficiency": resource}, indent=2))


from benchmark_protocol import _metrics


def _evaluate(args):
    out = Path(args.out)
    predictions = _read_json(out / f"{args.split}_predictions.json")
    metrics = _metrics(predictions)
    _write_json(out / f"{args.split}_metrics.json", metrics)
    print(json.dumps(metrics, indent=2))


def _add_common(parser):
    parser.add_argument("--out", required=True, help="VulReaD experiment output directory")


def build_parser():
    parser = argparse.ArgumentParser(
        description="VulReaD: 13-class security KG + DeepSeek API rationale distillation + local QLoRA/ORPO student + KG-guided inference",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("prepare", help="Build 13-class CWE abstraction KG and load CWEMap commit partitions")
    _add_common(p)
    p.add_argument("--dataset", choices=["treevul", "primevul"], required=True)
    p.add_argument("--data-dir", required=True)
    p.add_argument("--taxonomy-csv", required=True)
    p.add_argument("--run-config", default=None)
    p.add_argument("--benchmark-manifest", default=None)
    p.add_argument("--abstraction-classes-json", required=True,
                   help="Exact 13-class schema from original VulReaD source; not synthesized by this script")
    p.add_argument("--embedding-model", default="sentence-transformers/all-MiniLM-L6-v2")
    p.add_argument("--embedding-device", default="cpu")
    p.set_defaults(func=_prepare)

    p = sub.add_parser("distill", help="Generate teacher preferred/alternative-CWE rationale pairs using DeepSeek API")
    _add_common(p)
    p.add_argument("--prepared-dir", required=True, help="<out>/prepared created by prepare")
    p.add_argument("--teacher-model", default=DEFAULT_TEACHER_MODEL)
    p.add_argument("--api-base-url", default="https://api.deepseek.com")
    p.add_argument("--api-key-env", default="DEEPSEEK_API_KEY")
    p.add_argument("--temperature", type=float, default=0.0)
    p.add_argument("--max-output-tokens", type=int, default=1400)
    p.add_argument("--input-price-per-million", type=float)
    p.add_argument("--output-price-per-million", type=float)
    p.add_argument("--max-input-chars", type=int, default=16000)
    p.add_argument("--top-k", type=int, default=12)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--log-every", type=int, default=25)
    p.add_argument("--distill-validation", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--refresh-cache", action="store_true")
    p.set_defaults(func=_distill)

    p = sub.add_parser("train", help="QLoRA 4-bit student training with SFT + ORPO objective")
    _add_common(p)
    p.add_argument("--student-model", default=DEFAULT_STUDENT_MODEL)
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--learning-rate", type=float, default=2e-5)
    p.add_argument("--effective-batch-size", type=int, default=64)
    p.add_argument("--per-device-batch-size", type=int, default=1)
    p.add_argument("--gradient-accumulation-steps", type=int, default=64)
    p.add_argument("--max-length", type=int, default=4096)
    p.add_argument("--lora-rank", type=int, default=16)
    p.add_argument("--lora-alpha", type=int, default=32)
    p.add_argument("--lora-dropout", type=float, default=0.05)
    p.add_argument("--orpo-beta", type=float, default=0.1,
                   help="ORPO odds-ratio coefficient; the source paper gives lambda but does not report a numeric value")
    p.add_argument("--warmup-ratio", type=float, default=0.03)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--log-every", type=int, default=20)
    p.add_argument("--fp16", action=argparse.BooleanOptionalAction, default=True)
    p.set_defaults(func=_train)

    p = sub.add_parser("infer", help="KG-guided inference with the trained QLoRA/ORPO student")
    _add_common(p)
    p.add_argument("--prepared-dir", required=True)
    p.add_argument("--split", choices=["validation", "test"], required=True)
    p.add_argument("--student-model", default=DEFAULT_STUDENT_MODEL)
    p.add_argument("--top-k", type=int, default=12)
    p.add_argument("--max-input-tokens", type=int, default=DEFAULT_MAX_INPUT_TOKENS)
    p.add_argument("--max-new-tokens", type=int, default=DEFAULT_MAX_NEW_TOKENS)
    p.add_argument("--max-inference-patch-chars", type=int, default=64000)
    p.add_argument("--model-context-limit", type=int, default=None)
    p.add_argument("--inference-backend", choices=["local", "api"], default="local")
    p.add_argument("--api-deployment-manifest", default=None)
    p.add_argument("--api-key-env", default="VULREAD_STUDENT_API_KEY")
    p.add_argument("--log-every", type=int, default=25)
    p.add_argument("--fp16", action=argparse.BooleanOptionalAction, default=True)
    p.set_defaults(func=_infer)

    p = sub.add_parser("deployment-info", help="Generate the trained adapter's deployment metadata template")
    _add_common(p)
    p.set_defaults(func=_deployment_info)

    p = sub.add_parser("evaluate", help="Recompute common CWEMap metrics from saved predictions")
    _add_common(p)
    p.add_argument("--split", choices=["validation", "test"], required=True)
    p.set_defaults(func=_evaluate)
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if getattr(args, "top_k", 1) < 1:
        parser.error("--top-k must be positive")
    if getattr(args, "epochs", 1) < 1:
        parser.error("--epochs must be positive")
    if getattr(args, "effective_batch_size", 1) < 1:
        parser.error("--effective-batch-size must be positive")
    if getattr(args, "per_device_batch_size", 1) < 1:
        parser.error("--per-device-batch-size must be positive")
    if getattr(args, "gradient_accumulation_steps", 1) < 1:
        parser.error("--gradient-accumulation-steps must be positive")
    if getattr(args, "max_length", 3) < 3:
        parser.error("--max-length must be at least 3")
    if getattr(args, "orpo_beta", 0.1) <= 0:
        parser.error("--orpo-beta must be positive")
    if getattr(args, "warmup_ratio", 0.03) < 0 or getattr(args, "warmup_ratio", 0.03) >= 1:
        parser.error("--warmup-ratio must be in [0, 1)")
    if getattr(args, "log_every", 1) < 1:
        parser.error("--log-every must be positive")
    if getattr(args, "max_input_tokens", 1) < 1 or getattr(args, "max_new_tokens", 1) < 1:
        parser.error("inference token limits must be positive")
    if getattr(args, "max_inference_patch_chars", 1) < 1:
        parser.error("--max-inference-patch-chars must be positive")
    if getattr(args, "model_context_limit", None) is not None and args.model_context_limit < 1:
        parser.error("--model-context-limit must be positive")
    args.func(args)


if __name__ == "__main__":
    main()

                      
""" 
CWEMap full engine (PVR -> PGC -> TCPEA -> NERP -> HTR).
"""
from __future__ import annotations
import argparse, hashlib, json, math, os, random, re, sys, time, platform, importlib.metadata, itertools, difflib
from collections import defaultdict, Counter
from pathlib import Path
from typing import Any
import yaml
import networkx as nx
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

import cwemap_approach as core
from split_integrity import (
    audit_split_integrity, canonicalize_repository, normalize_commit_id,
    commit_key, dataset_split_policy, filter_training_references_by_sha, prepare_partition_rows,
)

from semantic_matching import bounded_semantic_vf2, nerp_score, _compatible_node
from pgc_schema import PHASES, NODE_TYPES, TRIPLE_SCHEMA_ID, PROMPT, validate_triples, _entity_id, _infer_node_type, triple_json_schema


def _has_package(name: str) -> bool:
    try: importlib.metadata.version(name); return True
    except importlib.metadata.PackageNotFoundError: return False

def _sha(obj: Any) -> str:
    raw = obj if isinstance(obj, bytes) else json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()

def _norm(s: str) -> str:
    s = re.sub(r"\s+", " ", str(s or "").strip()).lower()
    return re.sub(r"[^a-z0-9_$.:/<>-]+", "_", s)[:240]


class TripleExtractor:
    """Provider-neutral, cache-first structured triple extraction."""
    def __init__(self, provider: str, model: str, cache: Path, cache_only: bool = True):
        self.provider, self.model, self.cache_only = provider, model, cache_only
        self.cache = cache / provider / re.sub(r"[^A-Za-z0-9_.-]", "_", model)
        self.cache.mkdir(parents=True, exist_ok=True)
        self.calls = self.cached = self.input_tokens = self.output_tokens = 0
                                                                                 
                                                                             
        self.cache_input_tokens = self.cache_output_tokens = 0
        self._seen_cache_paths = set()
        self.cache_entries = []
        self.client = None
        if not cache_only:
            if provider in {"openai", "deepseek"}:
                from openai import OpenAI
                if provider == "openai":
                    key = os.getenv("OPENAI_API_KEY"); base = None
                else:
                    key = os.getenv("DEEPSEEK_API_KEY"); base = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
                if not key: raise RuntimeError(f"Missing API key for {provider}")
                self.client = OpenAI(api_key=key, base_url=base)
            elif provider == "gemini":
                from google import genai
                key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
                if not key: raise RuntimeError("Missing GEMINI_API_KEY/GOOGLE_API_KEY")
                self.client = genai.Client(api_key=key)
            else: raise ValueError("provider must be openai, deepseek, or gemini")

    _json_schema = staticmethod(triple_json_schema)

    def _input(self, patch) -> dict:
        files = []
        for item in patch.analysis_file_records("prompt"):
            name = core.scrub(item.get("file_name", ""))
            before = core.scrub(item.get("before", ""))
            after = core.scrub(item.get("after", ""))
            diff = "\n".join(difflib.unified_diff(before.splitlines(), after.splitlines(),
                                                    fromfile=name, tofile=name, lineterm=""))
            files.append({"file_name": name, "before": before, "after": after,
                          "patch_diff": diff, "method_context": core.scrub(item.get("method_context", ""))})
        return {"task": PROMPT, "files": files}

    def extract(self, patch, force=False) -> dict:
        payload = self._input(patch)
        sig = _sha([TRIPLE_SCHEMA_ID, self.provider, self.model, payload])
        path = self.cache / f"{sig}.json"
        cache_path = path
        obj = None
        if cache_path.is_file() and not force:
            try:
                obj = validate_triples(json.loads(cache_path.read_text(encoding="utf-8")), strict=True)
                materialize_triple_graph(obj)
            except (ValueError, TypeError, KeyError) as exc:
                if self.cache_only:
                    raise ValueError(f"Invalid annotation for {patch.key}: {cache_path}: {exc}") from exc
                obj = None
        if obj is not None:
            obj.setdefault("_provenance", {})["cache_file"] = str(cache_path)
            provenance=obj.get("_provenance",{})
            cache_key=str(cache_path.resolve())
            if cache_key not in self._seen_cache_paths:
                self.cache_input_tokens += int(provenance.get("request_input_tokens",0) or 0)
                self.cache_output_tokens += int(provenance.get("request_output_tokens",0) or 0)
                self._seen_cache_paths.add(cache_key)
            self.cached += 1
            self.cache_entries.append(cache_path)
            return obj
        if self.cache_only: raise RuntimeError(f"cache miss for {patch.key}; cache-only mode: {path}")
        last_error=None; provider_meta={}
        input_before,output_before=self.input_tokens,self.output_tokens
        for attempt in range(3):
            try:
                if self.provider in {"openai", "deepseek"}:
                    fmt=({"type":"json_schema","json_schema":{"name":"cwemap_patch_triples","strict":True,"schema":self._json_schema()}}
                         if self.provider=="openai" else {"type":"json_object"})
                    response = self.client.chat.completions.create(
                        model=self.model,
                        messages=[{"role":"system","content":"Follow the extraction specification exactly. Return only valid JSON."},
                                  {"role":"user","content":json.dumps(payload, ensure_ascii=False)}],
                        response_format=fmt, temperature=0.0, max_tokens=7000, timeout=120)
                    text = response.choices[0].message.content or ""
                    provider_meta={"response_id":getattr(response,"id",None),"returned_model":getattr(response,"model",None),
                                   "finish_reason":getattr(response.choices[0],"finish_reason",None)}
                    usage = getattr(response, "usage", None)
                    self.input_tokens += int(getattr(usage,"prompt_tokens",0) or 0)
                    self.output_tokens += int(getattr(usage,"completion_tokens",0) or 0)
                else:
                    response = self.client.models.generate_content(
                        model=self.model,
                        contents=json.dumps(payload, ensure_ascii=False),
                        config={"system_instruction":"Follow the extraction specification exactly. Return JSON only.",
                                "response_mime_type":"application/json", "temperature":0.0})
                    text = response.text or ""
                    provider_meta={"returned_model":getattr(response,"model_version",None),
                                   "response_id":getattr(response,"response_id",None)}
                    usage = getattr(response, "usage_metadata", None)
                    self.input_tokens += int(getattr(usage,"prompt_token_count",0) or 0)
                    self.output_tokens += int(getattr(usage,"candidates_token_count",0) or 0)
                obj=validate_triples(json.loads(text), strict=True)
                materialize_triple_graph(obj)
                break
            except Exception as exc:
                last_error=exc
                if attempt<2: time.sleep(2**attempt)
        else:
            raise RuntimeError(f"{self.provider} triple extraction failed for {patch.key}: {last_error}") from last_error
        obj["_provenance"] = {"provider":self.provider,"model":self.model,"schema":TRIPLE_SCHEMA_ID,
                              "input_tokens_total":self.input_tokens,"output_tokens_total":self.output_tokens,
                              "request_input_tokens":self.input_tokens-input_before,
                              "request_output_tokens":self.output_tokens-output_before,
                              "provider_response":provider_meta,"cache_file":str(path)}
        core.json_write(path, obj)
                                                                               
                                                                            
        self._seen_cache_paths.add(str(path.resolve()))
        self.cache_entries.append(path)
        self.calls += 1
        return obj

    def usage_snapshot(self):
        return {"live_input_tokens":self.input_tokens,
                "live_output_tokens":self.output_tokens,
                "unique_cache_generation_input_tokens":self.cache_input_tokens,
                "unique_cache_generation_output_tokens":self.cache_output_tokens,
                "cache_hits":self.cached,
                "api_calls":self.calls}



def materialize_triple_graph(triples: dict) -> nx.MultiDiGraph:
    """Materialize the three phase components and explicit cross-phase edges.

    Nodes are patch- and phase-specific. Same-entity correspondence edges are
    created only for consistently typed, scope-qualified identifiers present
    in more than one phase. Parallel, semantically distinct edges are retained.
    """
    triples = validate_triples(triples)
    g = nx.MultiDiGraph()
    entity_phase_nodes = {}
    explicit_types = {}
    for phase in PHASES:
        for t in triples[phase]:
            for role in ("head", "tail"):
                if role + "_type" in t:
                    explicit_types[_entity_id(t[role])] = t[role + "_type"]
    seen_edges = set()

    def add_unique_edge(src, dst, relation, category, phase, provenance,
                        src_phase, dst_phase):
        signature = (src, dst, relation, category, phase, provenance)
        if signature in seen_edges:
            return
        seen_edges.add(signature)
        g.add_edge(src, dst, relation=relation, category=category, phase=phase,
                   provenance=provenance, src_phase=src_phase, dst_phase=dst_phase)

    for phase in PHASES:
        for t in triples[phase]:
            for entity in (t["head"], t["tail"]):
                eid = _entity_id(entity)
                node_key = (phase, eid)
                normalized_type = explicit_types.get(eid, _infer_node_type(entity, ""))
                nid = f"{phase}::{eid}"
                if nid not in g:
                    g.add_node(nid, entity=entity, normalized_entity=eid,
                               node_type=normalized_type, phase=phase)
                entity_phase_nodes[node_key] = nid
            h = entity_phase_nodes[(phase, _entity_id(t["head"]))]
            tail = entity_phase_nodes[(phase, _entity_id(t["tail"]))]
            add_unique_edge(h, tail, _norm(t["relation"]), "intra", phase,
                            t["evidence_status"], phase, phase)

    for e in triples["cross_phase_edges"]:
        src_key = (e["source_phase"], _entity_id(e["source_entity"]))
        dst_key = (e["target_phase"], _entity_id(e["target_entity"]))
        src = entity_phase_nodes.get(src_key)
        dst = entity_phase_nodes.get(dst_key)
        if src is None or dst is None:
            raise ValueError(
                "Cross-phase edge endpoint is absent from its phase triples: "
                f"{e['source_phase']}:{e['source_entity']} -> "
                f"{e['target_phase']}:{e['target_entity']}"
            )
        add_unique_edge(src, dst, _norm(e["relation"]), e["category"],
                        f"{e['source_phase']}->{e['target_phase']}",
                        e["evidence_status"], e["source_phase"], e["target_phase"])

                                                                          
                                                                             
                                                                         
    by_entity = defaultdict(list)
    for nid, a in g.nodes(data=True):
        by_entity[a["normalized_entity"]].append((nid, a["phase"], a["node_type"]))
    order = {phase: i for i, phase in enumerate(PHASES)}
    unqualified_entities = []
    for entity, items in by_entity.items():
                                                                           
                                                                              
                                           
        if not any(marker in entity for marker in ("::", "/", ".")):
            if len(items) > 1:
                unqualified_entities.append(entity)
            continue
        items.sort(key=lambda item: order[item[1]])
        for i, (src, src_phase, src_type) in enumerate(items):
            for dst, dst_phase, dst_type in items[i + 1:]:
                if src_type != dst_type:
                    raise ValueError(
                        f"Cross-phase entity {entity!r} changes node type: "
                        f"{src_type} vs {dst_type}"
                    )
                if any(a["category"] == "corr" for a in g.get_edge_data(src, dst, default={}).values()):
                    continue
                add_unique_edge(src, dst, "same_program_entity", "corr",
                                f"{src_phase}->{dst_phase}", "inferred",
                                src_phase, dst_phase)

    g.graph["schema"] = TRIPLE_SCHEMA_ID
    g.graph["phase_order"] = list(PHASES)
    g.graph["unqualified_cross_phase_identity_candidates"] = sorted(unqualified_entities)
    g.graph["node_count_by_phase"] = dict(Counter(a["phase"] for _, a in g.nodes(data=True)))
    return g


_DEPENDENCY_RELATIONS = {
    "reads", "writes", "guards", "argument_to", "data_dependency",
    "control_dependency", "depends_on", "flows_to", "uses", "tainted_by",
    "derived_from", "controls", "passes_to", "receives", "consumes",
    "produces", "evaluates", "depends", "data_flows_to", "control_flows_to",
}


def _is_dependency_edge(attrs):
    if attrs.get("category") == "dep":
        return True
    if attrs.get("category") != "intra":
        return False
    relation = re.sub(r"[^a-z0-9_]+", "_", str(attrs.get("relation", "")).lower())
    return relation in _DEPENDENCY_RELATIONS


def security_core(g, radius=1):
    """Extract the target security core using directed data/control dependencies.

    Seed categories follow the paper: untrusted inputs, validation checks,
    security-sensitive operations and control predicates. Expansion traverses
    supported dependency edges in both incoming and outgoing directions up to d.
    Once nodes are selected, all original edges among them are retained.
    """
    if radius < 0:
        raise ValueError("security-core neighborhood depth must be non-negative")
    seed_types = {"untrusted_input", "validation_check",
                  "security_operation", "control_predicate"}
    seeds = [n for n, a in g.nodes(data=True) if a.get("node_type") in seed_types]
    if not seeds:
        empty = nx.MultiDiGraph()
        empty.graph["core_mode"] = "empty_core_no_security_seed"
        empty.graph["core_depth"] = int(radius)
        return empty
    keep = set(seeds)
    frontier = set(seeds)
    for _depth in range(int(radius)):
        next_frontier = set()
        for node in frontier:
            for _u, v, _k, attrs in g.out_edges(node, keys=True, data=True):
                if _is_dependency_edge(attrs) and v not in keep:
                    next_frontier.add(v)
            for u, _v, _k, attrs in g.in_edges(node, keys=True, data=True):
                if _is_dependency_edge(attrs) and u not in keep:
                    next_frontier.add(u)
        keep.update(next_frontier)
        frontier = next_frontier
        if not frontier:
            break
    core_graph = g.subgraph(keep).copy()
    core_graph.graph.update({"core_mode": "dependency_neighborhood", "core_depth": int(radius),
                             "seed_count": len(seeds), "selected_node_count": len(keep)})
    return core_graph


def _phase_signature(g):
    node_counts = Counter((a.get("phase"), a.get("node_type"))
                          for _, a in g.nodes(data=True))
    intra_counts = Counter()
    cross_counts = Counter()
    for _u, _v, _k, a in g.edges(keys=True, data=True):
        if a.get("category") == "intra":
            intra_counts[a.get("src_phase", a.get("phase"))] += 1
        elif a.get("category") in {"corr", "dep"}:
            cross_counts[(a.get("src_phase"), a.get("dst_phase"), a.get("category"))] += 1
    return node_counts, intra_counts, cross_counts


def _signature_feasible(target_sig, reference_sig):
    qn, qi, qc = target_sig
    rn, ri, rc = reference_sig
    return (all(rn[k] >= v for k, v in qn.items()) and
            all(ri[k] >= v for k, v in qi.items()) and
            all(rc[k] >= v for k, v in qc.items()))


def run_sea(qg, reference_graphs, encoder, threshold, budget, core_depth=1):
    """TCPEA against complete reference graphs, followed by NERP per mapping."""
    qcore = security_core(qg, radius=core_depth)
    records, diagnostics = [], []
    if qcore.number_of_nodes() == 0:
        return qcore, records, [{"reference": "*", "status": "EMPTY_CORE"}]
    target_signature = _phase_signature(qcore)
    target_available_phases = {a["phase"] for _, a in qcore.nodes(data=True)}
    for ref_key, reference_graph, pvr_score in reference_graphs:
        if reference_graph.number_of_nodes() == 0:
            diagnostics.append({"reference": ref_key, "status": "EMPTY_REFERENCE_GRAPH"})
            continue
        reference_signature = _phase_signature(reference_graph)
        if not _signature_feasible(target_signature, reference_signature):
            def signature_json(signature):
                nodes, intra, cross = signature
                return {"nodes": [{"phase": k[0], "node_type": k[1], "count": v}
                                   for k, v in sorted(nodes.items())],
                        "intra_edges": [{"phase": k, "count": v}
                                        for k, v in sorted(intra.items())],
                        "cross_phase_edges": [{"source_phase": k[0], "target_phase": k[1],
                                               "category": k[2], "count": v}
                                              for k, v in sorted(cross.items())]}
            diagnostics.append({"reference": ref_key, "status": "SIGNATURE_REJECTED",
                                "target_signature": signature_json(target_signature),
                                "reference_signature": signature_json(reference_signature)})
            continue
        mappings, diag = bounded_semantic_vf2(qcore, reference_graph, encoder,
                                               threshold=threshold, budget=budget)
        diagnostics.append({"reference": ref_key, **diag})
        if not mappings:
            continue
        scored = []
        for mapping in mappings:
            score, detail = nerp_score(qcore, reference_graph, mapping, encoder)
            scored.append((score, detail, mapping))
        score, detail, mapping = max(scored, key=lambda item: (item[0],
                                      tuple(sorted(item[2]["nodes"].items()))))
        matched_target_phases = {qcore.nodes[q]["phase"] for q in mapping["nodes"]}
        phase_coverage = (len(matched_target_phases & target_available_phases) /
                          max(1, len(target_available_phases)))
        phase_consistency = sum(_compatible_node(qcore.nodes[q], reference_graph.nodes[r])
                                for q, r in mapping["nodes"].items())
        edge_consistency = sum(
            (qcore.edges[qe].get("category"), qcore.edges[qe].get("src_phase"), qcore.edges[qe].get("dst_phase")) ==
            (reference_graph.edges[re].get("category"), reference_graph.edges[re].get("src_phase"), reference_graph.edges[re].get("dst_phase"))
            for qe, re in mapping["edges"].items())
        structural_alignment = (phase_consistency + edge_consistency) / max(1, len(mapping["nodes"]) + len(mapping["edges"]))
        records.append({"reference": ref_key, "pvr_score": float(pvr_score),
                        "structural_alignment": float(structural_alignment),
                        "nerp_score": float(score), "nerp_detail": detail,
                        "phase_coverage": float(phase_coverage),
                        "phases": sorted(matched_target_phases),
                        "matched_nodes": len(mapping["nodes"]),
                        "matched_edges": len(mapping["edges"]),
                        "mappings_scored": len(scored), "mapping": mapping})
    records.sort(key=lambda x: (-x["nerp_score"], -x["pvr_score"], x["reference"]))
    return qcore, records, diagnostics


def _softmax_weights(values):
    values = np.asarray(values, dtype=float)
    if values.size == 0:
        return np.asarray([], dtype=float)
    shifted = values - np.max(values)
    exps = np.exp(np.clip(shifted, -60.0, 0.0))
    total = float(exps.sum())
    return exps / total if total > 0 else np.full(values.size, 1.0 / values.size)


def _candidate_path_support(path, evidence, reference_paths, evidence_weights,
                            use_coverage=True, use_alignment=True):
    support_indices = []
    for i, item in enumerate(evidence):
        ref_path = tuple(reference_paths.get(item["reference"], ()))
        if len(ref_path) >= len(path) and ref_path[:len(path)] == tuple(path):
            support_indices.append(i)
    if not support_indices:
        return {"score": 0.0, "support_mass": 0.0, "coverage": 0.0,
                "alignment": 0.0, "support": 0, "supporting_references": [],
                "supporting_phases": []}
    total_mass = float(np.sum(evidence_weights)) or 1.0
    support_mass = float(np.sum([evidence_weights[i] for i in support_indices]))
    s_nerp = support_mass / total_mass
    if use_coverage:
        local_w = np.asarray([evidence_weights[i] for i in support_indices], dtype=float)
        if local_w.sum() <= 0:
            local_w = np.ones(len(support_indices), dtype=float)
        coverage = float(np.average([evidence[i].get("phase_coverage", 0.0)
                                     for i in support_indices], weights=local_w))
    else:
        coverage = 0.0
    alignment = (sum(float(evidence[i].get("structural_alignment", 1.0)) for i in support_indices) / max(1, len(evidence))) if use_alignment else 0.0
    return {"support_mass": float(s_nerp), "coverage": float(coverage),
            "alignment": float(alignment), "score": 0.0, "support": len(support_indices),
            "supporting_references": [evidence[i]["reference"] for i in support_indices],
            "supporting_phases": sorted(set().union(*[
                set(evidence[i].get("phases", [])) for i in support_indices]))}


def _confidence_signals(best, ranked, evidence, reference_paths, max_depth):
    if not best:
        return {"prediction_score_support": 0.0, "candidate_separation": 0.0,
                "phase_coverage": 0.0, "historical_path_agreement": 0.0}
    best_score = float(best.get("score", 0.0))
    second_score = float(ranked[1][1].get("score", 0.0)) if len(ranked) > 1 else None
    separation = 1.0 if second_score is None else float(np.clip(best_score - second_score, 0.0, 1.0))
    predicted = tuple(best.get("path", ()))
    agreement_depth = min(len(predicted), max_depth)
    agree = 0
    for item in evidence:
        ref_path = tuple(reference_paths.get(item["reference"], ()))[:max_depth]
        if agreement_depth > 0 and len(ref_path) >= agreement_depth and ref_path[:agreement_depth] == predicted[:agreement_depth]:
            agree += 1
    agreement = agree / max(1, len(evidence))
    represented_phases = set(best.get("supporting_phases", [])) & set(PHASES)
    three_phase_coverage = len(represented_phases) / 3.0
    return {"prediction_score_support": float(np.clip(best_score, 0.0, 1.0)),
            "candidate_separation": separation,
            "phase_coverage": float(np.clip(three_phase_coverage, 0.0, 1.0)),
            "historical_path_agreement": float(np.clip(agreement, 0.0, 1.0))}


def htr_decode(evidence, reference_paths, taxonomy, beam=5, weights=(.6,.2,.2),
               max_depth=3, score_field="nerp_score", use_coverage=True,
               use_alignment=True, confidence_weights=(.25,.25,.25,.25)):
    """Candidate-conditioned, taxonomy-constrained beam decoding (Eq. 8).

    S_NERP is the normalized relevance mass of references supporting a path
    prefix. Cov is the relevance-weighted fraction of target-available phases
    represented in those correspondences. Align is the fraction of retained
    evidence mappings supporting that candidate prefix. The paper specifies
    these signals conceptually but not their exact normalization; these explicit
    bounded definitions make the implementation auditable and reproducible.
    """
    if any(w < 0 for w in weights) or not math.isclose(sum(weights), 1.0, abs_tol=1e-8):
        raise ValueError("HTR weights must be non-negative and sum to one")
    if any(w < 0 for w in confidence_weights) or not math.isclose(sum(confidence_weights), 1.0, abs_tol=1e-8):
        raise ValueError("confidence weights must be non-negative and sum to one")
    if not evidence:
        return {"path": [], "status": "NO_MATCHED_EVIDENCE", "confidence": 0.0,
                "confidence_components": {}, "ranking": []}
    evidence_paths = {item["reference"]: tuple(reference_paths.get(item["reference"], ()))[:max_depth]
                      for item in evidence}
    valid_evidence = []
    for item in evidence:
        path = evidence_paths[item["reference"]]
        if path and core._valid_hierarchical_path(path, taxonomy):
            valid_evidence.append(item)
    if not valid_evidence:
        return {"path": [], "status": "NO_TAXONOMY_VALID_PATH", "confidence": 0.0,
                "confidence_components": {}, "ranking": []}
    evidence = valid_evidence
    raw_scores = [float(item.get(score_field, 0.0)) for item in evidence]
    evidence_weights = _softmax_weights(raw_scores)
    w1, w2, w3 = weights
    path_features = {}

    def score_candidate(path):
        if path not in path_features:
            feature = _candidate_path_support(path, evidence, reference_paths,
                                              evidence_weights, use_coverage, use_alignment)
            feature["score"] = w1 * feature["support_mass"] + w2 * feature["coverage"] + w3 * feature["alignment"]
            feature["support_signal"] = "S_NERP" if score_field == "nerp_score" else "S_PVR"
            path_features[path] = feature
        return path_features[path]

    beam_paths = [()]
    terminal = []
    for depth in range(1, max_depth + 1):
        expanded = []
        for prefix in beam_paths:
            parent = prefix[-1] if prefix else core.ROOT
            for child in taxonomy.children.get(parent, []):
                candidate = prefix + (child,)
                if core._valid_hierarchical_path(candidate, taxonomy):
                    score_candidate(candidate)
                    expanded.append(candidate)
        if not expanded:
            break
        expanded = sorted(set(expanded), key=lambda p: (-path_features[p]["score"], p))[:beam]
        active = []
        for candidate in expanded:
            has_supported_child = any(
                core._valid_hierarchical_path(candidate + (child,), taxonomy)
                for child in taxonomy.children.get(candidate[-1], []))
            if len(candidate) >= max_depth or not has_supported_child:
                terminal.append(candidate)
            else:
                active.append(candidate)
        beam_paths = active
        if not beam_paths:
            break
    if beam_paths:
        terminal.extend(beam_paths)
    if not terminal:
        terminal = sorted(path_features, key=lambda p: (-path_features[p]["score"], p))[:beam]
    terminal = list(dict.fromkeys(terminal))
    ranked = sorted(((path, path_features[path]) for path in terminal),
                    key=lambda item: (-item[1]["score"], item[0]))
    best_path, best_features = ranked[0]
    best_record = {"path": list(best_path), **best_features}
    signals = _confidence_signals(best_record,
                                  [(list(p), f) for p, f in ranked],
                                  evidence, reference_paths, max_depth)
    confidence = float(np.clip(sum(w * signals[k] for w, k in zip(
        confidence_weights, ("prediction_score_support", "candidate_separation",
                             "phase_coverage", "historical_path_agreement"))), 0.0, 1.0))
    ranking = [{"path": list(path), **features} for path, features in ranked]
    return {"path": list(best_path), "status": "PREDICTED", "confidence": confidence,
            "confidence_type": "uncalibrated_evidence_based_score",
            "confidence_weights": list(confidence_weights),
            "confidence_components": signals, "ranking": ranking}

def _patch_transition_document(patch):
    """Token-level removed/added representation retaining file/diff-hunk markers."""
    chunks = []
    for item in patch.analysis_file_records("pvr"):
        name = core.scrub(item.get("file_name", "<unknown>"))
        removed = core.scrub(item.get("before", ""))
        added = core.scrub(item.get("after", ""))
        if removed or added:
            chunks.append(f"FILE {name} REMOVED {removed} ADDED {added}")
    return "\nDIFF_HUNK\n".join(chunks) or "empty_repair_transition"


def _patch_structural_signature(patch, builder=None):
    """Build a coarse structure signature from API, security and control cues.

    The graph is a lexical, diff-derived approximation (not a full CFG/PDG).
    It uses the preserved program graph builder's calls/guards/reads/writes/
    argument links plus method-context API and control tokens.
    """
    builder = builder or core.ProgramGraphBuilder(max_lines_per_phase=0, ast_mode="auto")
    graph = builder.build(patch, [])
    features = []
    for _node, attrs in graph.nodes(data=True):
        kind = attrs.get("node_kind", "unknown")
        name = _norm(attrs.get("name", ""))
        if kind in {"function_call", "predicate", "operator", "identifier"} and name:
            features.append(f"node_{kind}_{name}")
    for src, dst, _key, attrs in graph.edges(keys=True, data=True):
        relation = _norm(attrs.get("relation", ""))
        if relation in {"calls", "guards", "reads", "writes", "argument_to", "same_symbol", "evaluates"}:
            sk = graph.nodes[src].get("node_kind", "unknown")
            dk = graph.nodes[dst].get("node_kind", "unknown")
            features.append(f"edge_{relation}_{sk}_{dk}")
    contexts = core.scrub("\n".join(item.get("method_context", "")
                                       for item in patch.analysis_file_records("pvr")))
    calls = re.findall(r"\b([A-Za-z_$][\w$]*)\s*\(", contexts)
    controls = re.findall(r"\b(?:if|else|for|while|switch|case|try|catch|throw|return|assert|require)\b|&&|\|\||==|!=|<=|>=", contexts, re.I)
    security = re.findall(r"\b(?:size|length|path|root|array|index|buffer|auth|verify|sanitize|check|valid|permission|access|null|pointer|free|alloc|read|write|file|resolve|normalize|startsWith)\w*\b", contexts, re.I)
    features.extend(f"context_api_{x.lower()}" for x in calls[:300])
    features.extend(f"context_control_{x.lower()}" for x in controls[:300])
    features.extend(f"context_security_{x.lower()}" for x in security[:300])
    return " ".join(features) or "empty_structure"


class CWEMapRetriever(core.Retriever):
    """PVR Eq. (1): frozen semantic, token-transition and structural signals."""
    def __init__(self, train, queries, encoder):
        self.train = train
        self.train_keys = np.asarray([patch.key for patch in train], dtype=str)
        self.all = train + queries
        semantic_texts = [patch.semantic_text() for patch in self.all]
        encoder.precompute(semantic_texts)
        semantic_matrix = np.vstack([encoder.vector(text) for text in semantic_texts])
        self.semantic = (semantic_matrix @ semantic_matrix[:len(train)].T).astype(np.float32, copy=False)

        transition_docs = [_patch_transition_document(patch) for patch in self.all]
        self.patch_vectorizer = TfidfVectorizer(
            token_pattern=r"(?u)\b[\w$]+\b", ngram_range=(1, 2),
            max_features=16000, sublinear_tf=True
        )
        self.patch_vectorizer.fit(transition_docs[:len(train)])
        train_transition = self.patch_vectorizer.transform(transition_docs[:len(train)])
        self.patch_similarity = (self.patch_vectorizer.transform(transition_docs) @
                                 train_transition.T).toarray().astype(np.float32, copy=False)

        structural_builder = core.ProgramGraphBuilder(max_lines_per_phase=0, ast_mode="auto")
        structural_docs = [_patch_structural_signature(patch, structural_builder) for patch in self.all]
        self.code_vectorizer = TfidfVectorizer(
            token_pattern=r"(?u)\b[\w$]+\b", ngram_range=(1, 2),
            max_features=16000, sublinear_tf=True
        )
        self.code_vectorizer.fit(structural_docs[:len(train)])
        train_structure = self.code_vectorizer.transform(structural_docs[:len(train)])
        self.code_similarity = (self.code_vectorizer.transform(structural_docs) @
                                train_structure.T).toarray().astype(np.float32, copy=False)

        completeness = []
        for patch in train:
            records = patch.analysis_file_records("pvr")
            has_before = any(str(x.get("before", "")).strip() for x in records)
            has_after = any(str(x.get("after", "")).strip() for x in records)
            has_diff = any(core.normalize_ws(str(x.get("before", ""))) != core.normalize_ws(str(x.get("after", "")))
                           for x in records)
            has_context = any(str(x.get("method_context", "")).strip() for x in records)
            completeness.append(sum((has_before, has_after, has_diff, has_context)) / 4.0)
        self.completeness = np.asarray(completeness, dtype=np.float32)
        train_sim = self.patch_similarity[:len(train), :].copy()
        np.fill_diagonal(train_sim, 0.0)
        self.redundancy = (train_sim.max(axis=1).astype(np.float32, copy=False)
                           if len(train) > 1 else np.zeros(len(train), dtype=np.float32))
        self.index = {patch.key: i for i, patch in enumerate(self.all)}

    def rank(self, patch, weights, top_k):
        index = self.index[patch.key]
        alpha, beta, gamma, delta, mu = weights
        scores = (alpha * self.semantic[index] + beta * self.patch_similarity[index]
                  + gamma * self.code_similarity[index] + delta * self.completeness
                  - mu * self.redundancy)
        order = np.lexsort((self.train_keys, -scores))
        return [(self.train[j], float(scores[j])) for j in order
                if self.train[j].key != patch.key][:top_k]

    def rank_semantic_only(self, patch, top_k):
        """W/O PVR: conventional semantic-similarity-only reference retrieval."""
        index = self.index[patch.key]
        scores = self.semantic[index]
        order = np.lexsort((self.train_keys, -scores))
        return [(self.train[j], float(scores[j])) for j in order
                if self.train[j].key != patch.key][:top_k]


def run_patch(patch, train, retriever, extractor, encoder, taxonomy, reference_paths,
              args, ablation="full", rng=None):
    """Run the full pipeline or one precisely defined component ablation."""
    if ablation not in {"full", "without_pvr", "without_sea", "without_htr"}:
        raise ValueError(f"unknown component ablation: {ablation}")
    if ablation == "without_pvr":
        selected = retriever.rank_semantic_only(patch, args.top_k)
    else:
        selected = retriever.rank(patch, args.pvr_weights, args.top_k)

    target_triples = extractor.extract(patch)
    target_graph = materialize_triple_graph(target_triples)
    reference_graphs, reference_triple_provenance = [], []
    for ref, score in selected:
        ref_triples = extractor.extract(ref)
        reference_triple_provenance.append({"reference": ref.key,
                                            "provenance": ref_triples.get("_provenance", {})})
        reference_graphs.append((ref.key, materialize_triple_graph(ref_triples), float(score)))

    if ablation == "without_sea":
                                                                            
                                                                                
        evidence = [{"reference": ref.key, "pvr_score": float(score),
                     "phase_coverage": 0.0, "phases": [], "sea_ablated": True}
                    for ref, score in selected]
        diagnostics = [{"reference": ref.key, "status": "SEA_ABLATED_PGC_RETAINED"}
                       for ref, _score in selected]
                                                                             
        target_core = nx.MultiDiGraph()
        target_core.graph["core_mode"] = "SEA_ablation_not_executed"
    else:
        target_core, evidence, diagnostics = run_sea(
            target_graph, reference_graphs, encoder, args.relation_threshold,
            args.search_budget, getattr(args, "core_depth", 1)
        )

    if ablation == "without_htr":
                                                                    
        if evidence:
            vote_weights = _softmax_weights([float(item["nerp_score"]) for item in evidence])
            votes = defaultdict(float)
            for item, weight in zip(evidence, vote_weights):
                path = tuple(reference_paths.get(item["reference"], ()))[:args.max_cwe_depth]
                if path:
                    votes[path] += float(weight)
            pred = list(sorted(votes, key=lambda path: (-votes[path], path))[0]) if votes else []
        else:
            pred = []
        output = {"path": pred, "status": "FLAT_NERP_WEIGHTED_REFERENCE_VOTE",
                  "confidence": None, "confidence_type": "not_applicable_without_htr", "ranking": []}
    elif ablation == "without_sea":
        output = htr_decode(evidence, reference_paths, taxonomy, args.beam,
                            (1.0, 0.0, 0.0), args.max_cwe_depth,
                            score_field="pvr_score", use_coverage=False,
                            use_alignment=False,
                            confidence_weights=getattr(args, "confidence_weights", (.25,.25,.25,.25)))
    else:
        output = htr_decode(evidence, reference_paths, taxonomy, args.beam,
                            args.htr_weights, args.max_cwe_depth,
                            confidence_weights=getattr(args, "confidence_weights", (.25,.25,.25,.25)))

                                                                              
                                                                             
    for item in evidence:
        item["reference_cwe_path"] = list(reference_paths.get(item["reference"], ()))
    return {"prediction": output, "evidence": evidence,
            "retrieved": [{"reference": patch.key, "score": float(score)}
                          for patch, score in selected],
            "tcpea_diagnostics": diagnostics, "target_graph": target_graph,
            "target_core": target_core, "target_triples": target_triples,
            "target_available_phases": sorted({a["phase"] for _, a in target_graph.nodes(data=True)}),
            "reference_triple_provenance": reference_triple_provenance}


def tune_pvr_weights(train, validation, retriever, top_k, initial=(.50,.30,.20,.05,.05), penalty_grid=(0.0,.05,.10)):
    """Validation-only retrieval tuning by exact reference-path Recall@K then MRR."""
    similarities = [tuple(initial[:3]), (.50,.30,.20), (.60,.20,.20), (.40,.35,.25), (.50,.25,.25)]
    grid = list(dict.fromkeys([tuple(initial)] + [sim + (delta, mu)
        for sim in similarities for delta, mu in itertools.product(
            sorted({*penalty_grid, float(initial[3])}), sorted({*penalty_grid, float(initial[4])}))]))
    train_paths={p.key:p.label for p in train}
    rows=[]
    for weights in grid:
        hits=[]; reciprocal=[]
        for q in validation:
            ranked=retriever.rank(q,weights,top_k)
            ranks=[i for i,(ref,_score) in enumerate(ranked,1) if train_paths.get(ref.key)==q.label]
            hits.append(1.0 if ranks else 0.0)
            reciprocal.append(1.0/min(ranks) if ranks else 0.0)
        rows.append({"weights":list(weights),"recall_at_k":float(np.mean(hits)),
                     "mrr":float(np.mean(reciprocal))})
    rows.sort(key=lambda x:(-x["recall_at_k"],-x["mrr"],x["weights"]))
    return tuple(rows[0]["weights"]),rows

def tune_htr(validation, val_out, taxonomy, reference_paths,
             initial_weights=(.60,.20,.20), initial_beam=5, max_depth=3,
             score_field="nerp_score", use_coverage=True, use_alignment=True,
             weight_candidates=None, beam_candidates=(3,5,7)):
    """Select HTR beam width and scoring weights on validation only."""
    weight_grid = (list(dict.fromkeys(tuple(x) for x in weight_candidates))
                   if weight_candidates is not None else
                   list(dict.fromkeys([tuple(initial_weights), (.40,.30,.30),
                                       (.50,.25,.25), (.60,.20,.20), (.70,.15,.15)])))
    beam_grid = sorted(set([int(initial_beam), *map(int, beam_candidates)]))
    candidates = []
    for weights in weight_grid:
        for beam in beam_grid:
            predictions = []
            for row in val_out:
                result = htr_decode(row["evidence"], reference_paths, taxonomy,
                                    beam, weights, max_depth, score_field,
                                    use_coverage, use_alignment)
                predictions.append({"key": row["key"], "path": result.get("path", []),
                                     "status": result.get("status")})
            metrics = core.evaluate(validation, predictions)
            depth_metrics = metrics.get(f"depth_{max_depth}", {})
            objective = (.40 * depth_metrics.get("macro_f1", 0.0)
                         + .30 * depth_metrics.get("weighted_f1", 0.0)
                         + .20 * metrics.get("path_exact_accuracy", 0.0)
                         + .10 * metrics.get("path_fraction_pf", 0.0))
            candidates.append({"weights": list(weights), "beam": beam,
                               "objective": float(objective), "metrics": metrics,
                               "predictions": predictions})
    candidates.sort(key=lambda item: (-item["objective"], item["weights"], item["beam"]))
    return candidates[0], [{k: v for k, v in item.items() if k != "predictions"}
                           for item in candidates]


def tune_confidence_weights(validation, val_out, taxonomy, reference_paths, htr_weights,
                            beam, max_depth, use_coverage=True, use_alignment=True,
                            score_field="nerp_score"):
    """Select eta on validation by minimum Brier loss against exact path correctness.

    The resulting score remains an uncalibrated evidence estimate; this tuning
    chooses a validation-supported linear combination, not a calibration map.
    """
    signals, correctness = [], []
    patch_by_key = {patch.key: patch for patch in validation}
    for row in val_out:
        result = htr_decode(row["evidence"], reference_paths, taxonomy,
                            beam=beam, weights=htr_weights, max_depth=max_depth,
                            use_coverage=use_coverage, use_alignment=use_alignment,
                            score_field=score_field)
        signals.append(result.get("confidence_components", {}))
        gold = tuple(patch_by_key[row["key"]].label)[:max_depth]
        pred = tuple(result.get("path", ()))[:max_depth]
        correctness.append(1.0 if pred == gold and bool(pred) else 0.0)
    names = ("prediction_score_support", "candidate_separation", "phase_coverage",
             "historical_path_agreement")
    grid = []
                                                                         
    for a in range(11):
        for b in range(11-a):
            for c in range(11-a-b):
                d = 10-a-b-c
                weights = (a/10, b/10, c/10, d/10)
                pred_conf = [sum(w * float(sig.get(name, 0.0))
                                 for w, name in zip(weights, names)) for sig in signals]
                brier = float(np.mean([(p-y)**2 for p, y in zip(pred_conf, correctness)])) if pred_conf else 1.0
                grid.append({"weights": list(weights), "brier_score": brier})
    grid.sort(key=lambda item: (item["brier_score"], item["weights"]))
    return tuple(grid[0]["weights"]), grid


def dataset_split_statistics(rows):
    """Describe raw records using canonical repository/commit identities."""
    commits = set()
    repos = set()
    files = set()
    commit_shas = set()
    for row in rows:
        repo = canonicalize_repository(row.get("repo"))
        commit = normalize_commit_id(row.get("commit_id"))
        file_name = str(row.get("file_name", "")).strip()
        if repo:
            repos.add(repo)
        if repo and commit:
            commits.add((repo, commit))
        if commit:
            commit_shas.add(commit)
        if file_name:
            files.add((repo, commit, file_name))
    return {
        "unique_commit_keys": len(commits),
        "unique_commit_shas": len(commit_shas),
        "unique_files": len(files),
        "repositories": len(repos),
        "total_records": len(rows),
    }


def validate_frozen_taxonomy_paths(splits, taxonomy):
    audit = {}
    failures = []
    for split_name, patches in splits.items():
        invalid = []
        for patch in patches:
            if not core._valid_hierarchical_path(tuple(patch.label), taxonomy):
                invalid.append({"key": patch.key, "path": list(patch.label)})
        audit[split_name] = {"patches": len(patches), "valid_paths": len(patches)-len(invalid),
                             "invalid_paths": len(invalid), "invalid_examples": invalid[:20]}
        failures.extend((split_name, item) for item in invalid)
    if failures:
        raise ValueError(
            "Selected patch labels contain paths absent from the frozen CWE View-1000 taxonomy; "
            f"do not silently augment the taxonomy. Examples: {failures[:10]}"
        )
    return audit


def serialize_evidence_record(record):
    out={k:v for k,v in record.items() if k!="mapping"}
    mapping=record.get("mapping")
    if mapping:
        out["mapping"]={
            "nodes":[{"target":q,"reference":r} for q,r in sorted(mapping["nodes"].items())],
            "edges":[{"target":[qu,qv,str(qk)],"reference":[ru,rv,str(rk)]}
                     for (qu,qv,qk),(ru,rv,rk) in sorted(mapping["edges"].items(),key=lambda x:str(x[0]))]}
    return out

def read_pipeline_config(path):
    config = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(config, dict) or config.get("profile") != "cwemap_pipeline":
        raise ValueError("Invalid CWEMap configuration")
    return config


def main():
    config_parser = argparse.ArgumentParser(add_help=False)
    config_parser.add_argument("--config", type=Path, default=Path(__file__).parent / "config" / "cwemap_pipeline.yaml")
    config_args, _ = config_parser.parse_known_args()
    defaults = read_pipeline_config(config_args.config)
    ap = argparse.ArgumentParser(description="Research-pipeline CWEMap full pipeline (no component ablations)")
    ap.add_argument("--config", type=Path, default=config_args.config)
    ap.add_argument("--dataset", choices=["treevul", "primevul"], required=True,
                    help="Benchmark whose original train/validation/test partitions are supplied")
    ap.add_argument("--data-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--taxonomy-csv", type=Path, required=True,
                    help="Frozen official MITRE CWE View-1000 CSV; no training-path augmentation")
    ap.add_argument("--encoder", type=Path, required=True,
                    help="Pinned local CodeBERT snapshot directory")
    ap.add_argument("--device", default="auto")
    ap.add_argument("--backend", choices=["openai", "deepseek", "gemini"], default="deepseek")
    ap.add_argument("--model", required=True)
    ap.add_argument("--cache-dir", type=Path, required=True)
    ap.add_argument("--cache-only", action="store_true", default=True)
    ap.add_argument("--allow-api", action="store_true")
    ap.add_argument("--train-size", type=int, default=None,
                    help="Number of distinct commit targets; defaults to all valid unique commits in train_set.json")
    ap.add_argument("--val-size", type=int, default=None,
                    help="Number of distinct commit targets; defaults to all unique commits in validation_set.json")
    ap.add_argument("--test-size", type=int, default=None,
                    help="Number of distinct commit targets; defaults to all unique commits in test_set.json")
    ap.add_argument("--seed", type=int, default=defaults["seed"])
    ap.add_argument("--top-k", type=int, default=defaults["top_k"])
    ap.add_argument("--beam", type=int, default=defaults["beam_initial"])
    ap.add_argument("--relation-threshold", type=float, default=defaults["relation_threshold"])
    ap.add_argument("--search-budget", type=int, default=defaults["search_budget"])
    ap.add_argument("--core-depth", type=int, default=defaults["core_depth"])
    ap.add_argument("--pvr-weights", type=core.parse_weights,
                    default=tuple(defaults["pvr_weights_initial"]))
    ap.add_argument("--htr-weights", type=float, nargs=3, default=tuple(defaults["htr_weights_initial"]))
    ap.add_argument("--max-cwe-depth", type=int, default=defaults["max_cwe_depth"])
    ap.add_argument("--input-price-per-million", type=float, default=None)
    ap.add_argument("--output-price-per-million", type=float, default=None)
    args = ap.parse_args()

    positive = (args.top_k, args.beam, args.search_budget, args.max_cwe_depth)
    requested_sizes = (args.train_size, args.val_size, args.test_size)
    if min(positive) <= 0 or any(value is not None and value <= 0 for value in requested_sizes) or args.core_depth < 0:
        ap.error("explicit split sizes, top-k, beam, search budget and CWE depth must be positive; core depth must be non-negative")
    if (args.input_price_per_million is None) != (args.output_price_per_million is None):
        ap.error("provide both input and output token prices, or neither")
    if args.input_price_per_million is not None and min(args.input_price_per_million, args.output_price_per_million) < 0:
        ap.error("token prices must be non-negative")
    if not -1.0 <= args.relation_threshold <= 1.0:
        ap.error("relation threshold must be in [-1,1]")
    if any(w < 0 for w in args.htr_weights) or not math.isclose(sum(args.htr_weights), 1.0, abs_tol=1e-8):
        ap.error("HTR weights must be non-negative and sum to one")
    if len(args.pvr_weights) != 5 or any(not math.isfinite(w) or w < 0 for w in args.pvr_weights):
        ap.error("PVR weights must be five finite nonnegative values")
    if args.max_cwe_depth != 3:
        ap.error("The benchmark evaluates depth-three CWE paths")
    if args.allow_api:
        args.cache_only = False
    if not args.encoder.is_dir():
        ap.error("--encoder must point to a pinned local model/tokenizer snapshot directory")
    if not args.taxonomy_csv.is_file():
        ap.error("--taxonomy-csv must point to the frozen MITRE CWE View-1000 export")
    os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
    if args.out.exists() and any(args.out.iterdir()):
        ap.error("--out must be a new or empty directory; refusing to mix runs")
    args.out.mkdir(parents=True, exist_ok=True)
    random.seed(args.seed)
    np.random.seed(args.seed)
    try:
        import torch
        torch.manual_seed(args.seed)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(args.seed)
        torch.backends.cudnn.deterministic = True
        torch.backends.cudnn.benchmark = False
        torch.use_deterministic_algorithms(True, warn_only=True)
    except ImportError:
        pass

    raw = {name: core.read_rows(args.data_dir / f"{name}_set.json")
           for name in ("train", "validation", "test")}
    eligible, split_audit, reference_filter_audit = prepare_partition_rows(raw, args.dataset)
    taxonomy = core.Taxonomy([], taxonomy_csv=args.taxonomy_csv)
    taxonomy.source = "external_frozen_mitre_cwe_view_1000_no_training_augmentation"
    grouping_audit = {}
    used = set()
    selected = {}
    for name, size, seed in (("train", args.train_size, args.seed),
                             ("validation", args.val_size, args.seed + 1),
                             ("test", args.test_size, args.seed + 2)):
        grouping_audit[name] = {}
        selected[name] = core.pick_patches(eligible[name], name, size, seed, used,
            required_depth=args.max_cwe_depth, taxonomy=taxonomy, audit=grouping_audit[name])
        if not selected[name]:
            raise ValueError(f"No eligible depth-{args.max_cwe_depth} commits in {name}")
    train, val, test = (selected[name] for name in ("train", "validation", "test"))
    args.train_size, args.val_size, args.test_size = len(train), len(val), len(test)
    dataset_stats = {name: dataset_split_statistics(rows) for name, rows in raw.items()}
    dataset_stats["training_reference_pool"] = dataset_split_statistics(eligible["train"])
    dataset_stats["grouping"] = grouping_audit
    core.json_write(args.out / "dataset_statistics.json", dataset_stats)
    core.json_write(args.out / "split_integrity_audit.json", split_audit)
    core.json_write(args.out / "reference_filter_audit.json", reference_filter_audit)
    core.json_write(args.out / "benchmark_manifest.json", {
        "dataset": args.dataset, "depth": args.max_cwe_depth,
        "input_sha256": {name + "_set.json": _sha((args.data_dir / (name + "_set.json")).read_bytes()) for name in raw},
        "taxonomy_csv_sha256": _sha(args.taxonomy_csv.read_bytes()),
        "splits": {name: [{"key": patch.key, "ground_truth": list(patch.label)} for patch in patches]
                   for name, patches in selected.items()},
        "grouping_audit": grouping_audit})
    taxonomy_path_audit = validate_frozen_taxonomy_paths(
        {"train": train, "validation": val}, taxonomy)
    (args.out / "taxonomy_path_validation.json").write_text(
        json.dumps(taxonomy_path_audit, indent=2), encoding="utf-8")
    (args.out / "taxonomy_frozen_children.json").write_text(
        json.dumps(taxonomy.children, indent=2), encoding="utf-8")
    taxonomy_provenance = {"source": taxonomy.source,
                           "taxonomy_csv": str(args.taxonomy_csv.resolve()),
                           "taxonomy_csv_sha256": _sha(args.taxonomy_csv.read_bytes()),
                           "node_count": int(getattr(taxonomy, "csv_node_count", 0)),
                           "edge_count": int(getattr(taxonomy, "csv_edge_count", 0)),
                           "training_path_augmentation": False}
    (args.out / "taxonomy_provenance.json").write_text(
        json.dumps(taxonomy_provenance, indent=2), encoding="utf-8")

                                                                              
                                                      
    test_queries = []
    for original in test:
        query = core.Patch(key=original.key, repo=original.repo, commit_id=original.commit_id,
                           file_name=original.file_name, before=original.before, after=original.after,
                           label=(), split=original.split, method_context=original.method_context,
                           files=original.files)
        test_queries.append(query)
    encoder = core.FrozenEncoder(args.encoder, args.device)
    pvr_started = time.perf_counter()
    retriever = CWEMapRetriever(train, val + test_queries, encoder)
    pvr_precompute_seconds = time.perf_counter() - pvr_started
    selected_pvr_weights, pvr_grid = tune_pvr_weights(
        train, val, retriever, args.top_k, args.pvr_weights,
        penalty_grid=defaults["pvr_validation_selection"]["completeness_and_redundancy_grid"])
    args.pvr_weights = selected_pvr_weights
    args.confidence_weights = (.25, .25, .25, .25)
    extractor = TripleExtractor(args.backend, args.model, args.cache_dir, args.cache_only)
    reference_paths = {patch.key: patch.label for patch in train}

    config = {"profile": "cwemap_pipeline",
              "configuration_sha256": _sha(args.config.read_bytes()),
              "configuration": defaults,
              "seed": args.seed, "dataset": args.dataset,
              "dataset_split_policy": dataset_split_policy(args.dataset),
              "backend": args.backend, "model": args.model,
              "data_dir": str(args.data_dir.resolve()),
              "taxonomy_csv": str(args.taxonomy_csv.resolve()),
              "cache_dir": str(args.cache_dir.resolve()),
              "source_sha256": {
                  "cwemap_pipeline.py": _sha(Path(__file__).read_bytes()),
                  "cwemap_approach.py": _sha(Path(core.__file__).read_bytes()),
                  "split_integrity.py": _sha(Path(__file__).with_name("split_integrity.py").read_bytes()),
                  "pgc_schema.py": _sha(Path(__file__).with_name("pgc_schema.py").read_bytes()),
                  "semantic_matching.py": _sha(Path(__file__).with_name("semantic_matching.py").read_bytes()),
              },
              "encoder": str(args.encoder.resolve()),
              "encoder_snapshot_sha256": _sha({p.relative_to(args.encoder).as_posix(): _sha(p.read_bytes())
                                                  for p in sorted(args.encoder.rglob("*")) if p.is_file()}),
              "top_k": args.top_k, "beam": args.beam,
              "relation_threshold": args.relation_threshold,
              "search_budget": args.search_budget, "core_depth": args.core_depth,
              "pvr_weights": list(args.pvr_weights), "htr_weights": list(args.htr_weights),
              "confidence_weights_initial": list(args.confidence_weights),
              "max_cwe_depth": args.max_cwe_depth,
              "taxonomy_source": taxonomy.source,
              "taxonomy_children_sha256": _sha(taxonomy.children),
              "taxonomy_training_path_augmentation": False,
              "split_keys": {"train": [p.key for p in train],
                             "validation": [p.key for p in val],
                             "test": [p.key for p in test]},
              "triple_format": TRIPLE_SCHEMA_ID,
              "cache_only": args.cache_only,
              "component_ablations_run_separately": True,
              "pvr_validation_selection": pvr_grid,
              "pvr_signal_definitions": {
                  "semantic": "frozen_code_encoder_cosine",
                  "repair_transition": "token_level_tfidf_unigrams_bigrams_over_removed_added_diff_hunks",
                  "code_structure": "lexical_program_graph_api_security_control_relation_features",
                  "completeness": ["vulnerable_code", "patched_code", "patch_changes", "localized_method_context"],
                  "redundancy": "maximum_training_reference_repair_transition_similarity_excluding_self",
                  "coefficient_selection": "validation_exact_reference_path_recall_at_k_then_mrr"},
              "tcpea_search_semantics": {
                  "reference_scope": "complete_reference_graph",
                  "security_core_depth": args.core_depth,
                  "search_budget_unit": "attempted_node_and_edge_assignments_per_reference",
                  "mapping_count_cap": None,
                  "edge_mapping": "injective_directed_relation_compatible_instances",
                  "provenance_is_hard_constraint": False},
              "htr_score_definition": {
                  "reference_relevance_weights": "softmax_over_fixed_NERP_scores_per_target",
                  "S_NERP": "normalized_relevance_mass_of_references_supporting_candidate_CWE_prefix",
                  "Cov": "NERP_weighted_mean_fraction_of_target_available_phases_represented",
                  "Align": "sum_of_phase_type_category_consistency_of_supporting_correspondences_divided_by_retained_correspondence_count",
                  "candidate_generation": "all_valid_children_of_retained_beam_in_frozen_taxonomy"},
              "confidence_signal_definitions": {
                  "prediction_score_support": "selected_bounded_HTR_score",
                  "candidate_separation": "clipped_best_minus_second_score; one_candidate_equals_one",
                  "phase_coverage": "number_of_before_delta_after_phases_represented_divided_by_three",
                  "historical_path_agreement": "unweighted_fraction_of_retained_references_sharing_the_selected_path_prefix_at_its_predicted_depth",
                  "weight_grid_step": 0.1,
                  "selection_objective": "minimum_validation_Brier_score_against_exact_path_correctness",
                  "interpretation": "uncalibrated_evidence_based_score_not_probability"},
              "selected_pvr_weights": list(selected_pvr_weights),
              "split_integrity_audit": split_audit,
               "reference_filter_audit": reference_filter_audit,
              "input_sha256": {name: _sha((args.data_dir / name).read_bytes())
                               for name in ("train_set.json", "validation_set.json", "test_set.json")},
              "taxonomy_csv_sha256": _sha(args.taxonomy_csv.read_bytes()),
              "dataset_statistics": dataset_stats,
              "runtime": {"python": sys.version, "platform": platform.platform(),
                          "device_requested": args.device,
                          "packages": {name: importlib.metadata.version(name)
                                       for name in ("numpy", "networkx", "scikit-learn", "torch",
                                                    "transformers", "openai", "google-genai")
                                       if _has_package(name)}}}
    (args.out / "run_config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")

    def evaluate_split(patches, split):
        output_rows = []
        for index, patch in enumerate(patches, 1):
            usage_before = extractor.usage_snapshot()
            started = time.perf_counter()
            result = run_patch(patch, train, retriever, extractor, encoder,
                               taxonomy, reference_paths, args, "full")
            elapsed = time.perf_counter() - started
            usage_after = extractor.usage_snapshot()
            prediction = result["prediction"]
            token_delta = {key: usage_after[key] - usage_before[key]
                           for key in usage_after if key.endswith("tokens") or key in {"cache_hits", "api_calls"}}
            output_rows.append({"key": patch.key,
                                "prediction": prediction.get("path", []),
                                "status": prediction.get("status"),
                                "confidence": prediction.get("confidence"),
                                "confidence_components": prediction.get("confidence_components", {}),
                                "htr_ranking": prediction.get("ranking", []),
                                "elapsed_seconds": elapsed, "token_usage": token_delta,
                                "target_available_phases": result["target_available_phases"],
                                "evidence": [serialize_evidence_record(e) for e in result["evidence"]],
                                "target_graph_summary": {"nodes": result["target_graph"].number_of_nodes(),
                                                          "edges": result["target_graph"].number_of_edges(),
                                                          "core_nodes": result["target_core"].number_of_nodes(),
                                                          "core_edges": result["target_core"].number_of_edges(),
                                                          "schema": result["target_graph"].graph.get("schema")},
                                "target_triple_cache": result["target_triples"].get("_provenance", {}),
                                "reference_triple_caches": result["reference_triple_provenance"],
                                "retrieved": result["retrieved"],
                                "tcpea_diagnostics": result["tcpea_diagnostics"]})
            print(f"[{split} {index}/{len(patches)}] {patch.key} -> {prediction.get('path', [])}", flush=True)
            (args.out / f"{split}_predictions_raw.json").write_text(
                json.dumps(output_rows, indent=2), encoding="utf-8")
        return output_rows

    val_out = evaluate_split(val, "validation")
    selected_htr, htr_grid = tune_htr(val, val_out, taxonomy, reference_paths,
                                     args.htr_weights, args.beam, args.max_cwe_depth,
                                     weight_candidates=list(dict.fromkeys([tuple(args.htr_weights), *map(tuple, defaults["htr_validation_grid"]["weights"])])),
                                     beam_candidates=defaults["htr_validation_grid"]["beam_widths"])
    args.htr_weights = tuple(selected_htr["weights"])
    args.beam = int(selected_htr["beam"])
    selected_confidence_weights, confidence_grid = tune_confidence_weights(
        val, val_out, taxonomy, reference_paths, args.htr_weights, args.beam,
        args.max_cwe_depth, use_coverage=True, use_alignment=True)
    args.confidence_weights = selected_confidence_weights
    config["selected_htr_weights"] = list(args.htr_weights)
    config["selected_beam"] = args.beam
    config["htr_validation_objective"] = (
        f"0.40*depth_{args.max_cwe_depth}_macro_f1 + 0.30*depth_{args.max_cwe_depth}_weighted_f1 "
        "+ 0.20*path_exact_accuracy + 0.10*PF")
    config["selected_confidence_weights"] = list(args.confidence_weights)
    config["confidence_weight_selection"] = "minimum validation Brier score against exact path correctness; score remains uncalibrated"
    (args.out / "run_config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")

    def finalize_predictions(rows, split):
        final_rows = []
        patch_lookup = {p.key: p for p in (val if split == "validation" else test)}
        for row in rows:
            pred = (htr_decode(row["evidence"], reference_paths, taxonomy,
                              args.beam, args.htr_weights, args.max_cwe_depth,
                              confidence_weights=args.confidence_weights)
                    if split == "validation" else {"path": row["prediction"], "status": row["status"],
                        "confidence": row["confidence"], "confidence_components": row["confidence_components"],
                        "ranking": row["htr_ranking"]})
            updated = dict(row)
                                                                                    
            updated["ground_truth"] = list(patch_lookup[row["key"]].label)
            updated["prediction"] = pred.get("path", [])
            updated["status"] = pred.get("status")
            updated["confidence"] = pred.get("confidence")
            updated["confidence_components"] = pred.get("confidence_components", {})
            updated["htr_ranking"] = pred.get("ranking", [])
            final_rows.append(updated)
        if split == "test":
            test_taxonomy_audit = validate_frozen_taxonomy_paths({"test": test}, taxonomy)
            taxonomy_path_audit.update(test_taxonomy_audit)
            (args.out / "taxonomy_path_validation.json").write_text(
                json.dumps(taxonomy_path_audit, indent=2), encoding="utf-8")
        metrics = core.evaluate(list({p.key: p for p in (val if split == "validation" else test)}.values()),
                                [{"key": row["key"], "path": row["prediction"], "status": row["status"]}
                                 for row in final_rows])
        (args.out / f"{split}_predictions.json").write_text(
            json.dumps(final_rows, indent=2), encoding="utf-8")
        (args.out / f"{split}_metrics.json").write_text(
            json.dumps(metrics, indent=2), encoding="utf-8")
        return final_rows, metrics

    val_final, val_metrics = finalize_predictions(val_out, "validation")
    test_raw = evaluate_split(test_queries, "test")
    test_final, test_metrics = finalize_predictions(test_raw, "test")

    live_inputs = [row["token_usage"].get("live_input_tokens", 0) for row in test_final]
    live_outputs = [row["token_usage"].get("live_output_tokens", 0) for row in test_final]
    mean_live_input = float(np.mean(live_inputs)) if live_inputs else 0.0
    mean_live_output = float(np.mean(live_outputs)) if live_outputs else 0.0
    live_cost = None
    if args.input_price_per_million is not None:
        live_cost = (mean_live_input * args.input_price_per_million +
                     mean_live_output * args.output_price_per_million) / 1_000_000
    unique_generation_input = extractor.input_tokens + extractor.cache_input_tokens
    unique_generation_output = extractor.output_tokens + extractor.cache_output_tokens
    processed_target_count = max(1, len(val) + len(test))
    all_metrics = {
        "validation": val_metrics, "test": test_metrics,
        "efficiency": {"mean_seconds_per_patch": float(np.mean([r["elapsed_seconds"] for r in test_final])) if test_final else 0.0,
                       "timing_mode": "cache_replay" if args.cache_only else "live_generation_and_cache_mixed",
                       "timing_scope": "per-target retrieval ranking, PGC, SEA, HTR, confidence; excludes model load and precomputed retrieval representations",
                       "pvr_precompute_seconds_all_partitions": pvr_precompute_seconds,
                       "input_price_per_million": args.input_price_per_million,
                       "output_price_per_million": args.output_price_per_million,
                       "cache_only": bool(args.cache_only),
                       "mean_live_api_input_tokens_per_test_patch": mean_live_input,
                       "mean_live_api_output_tokens_per_test_patch": mean_live_output,
                       "mean_live_api_total_tokens_per_test_patch": mean_live_input + mean_live_output,
                       "mean_live_api_cost_usd_per_test_patch": live_cost,
                       "unique_generation_input_tokens_validation_plus_test": unique_generation_input,
                       "unique_generation_output_tokens_validation_plus_test": unique_generation_output,
                       "amortized_unique_generation_cost_usd_per_validation_test_target": (
                           (unique_generation_input * args.input_price_per_million + unique_generation_output * args.output_price_per_million)
                           / (1_000_000 * processed_target_count) if args.input_price_per_million is not None else None),
                       "amortized_unique_generation_tokens_per_validation_test_target":
                           (unique_generation_input + unique_generation_output) / processed_target_count,
                       "cache_generation_tokens_are_counted_once_per_unique_cache_artifact": True},
        "selected_htr": {"weights": list(args.htr_weights), "beam": args.beam},
        "htr_validation_grid": htr_grid,
        "selected_confidence_weights": list(args.confidence_weights),
        "confidence_validation_grid": confidence_grid,
        "pvr_validation_grid": pvr_grid,
        "api": {"calls": extractor.calls, "cache_hits": extractor.cached,
                "live_input_tokens": extractor.input_tokens,
                "live_output_tokens": extractor.output_tokens,
                "unique_cache_generation_input_tokens": extractor.cache_input_tokens,
                "unique_cache_generation_output_tokens": extractor.cache_output_tokens,
                "cache_entries": [{"path": str(path), "sha256": _sha(path.read_bytes())}
                                  for path in sorted(set(extractor.cache_entries))]}
    }
    (args.out / "metrics.json").write_text(json.dumps(all_metrics, indent=2), encoding="utf-8")

    manifest = {"config_sha256": _sha(config),
                "train_keys_sha256": _sha(config["split_keys"]["train"]),
                "validation_keys_sha256": _sha(config["split_keys"]["validation"]),
                "test_keys_sha256": _sha(config["split_keys"]["test"]),
                "input_sha256": config["input_sha256"],
                "taxonomy_csv_sha256": config["taxonomy_csv_sha256"],
                "split_integrity_audit": split_audit,
                "reference_filter_audit": reference_filter_audit,
                "encoder_snapshot_sha256": config["encoder_snapshot_sha256"],
                "source_sha256": config["source_sha256"],
                "cache_entries": all_metrics["api"]["cache_entries"],
                "artifacts": {path.name: _sha(path.read_bytes())
                              for path in sorted(args.out.iterdir())
                              if path.is_file() and path.name != "manifest.json"}}
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


if __name__=="__main__":
    try: main()
    except Exception as exc:
        print(f"CWEMap pipeline failed: {exc}",file=sys.stderr); raise

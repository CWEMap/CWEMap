from __future__ import annotations
import re
from collections import defaultdict
from typing import Any

PHASES = ("before", "delta", "after")
NODE_TYPES = ("untrusted_input","data_input","operation","invocation_site","validation_check","control_predicate","security_operation","security_constraint","dependency","state","output","helper")
TRIPLE_SCHEMA_ID = "cwemap-phase-aware-graph"

PROMPT = r'''ROLE: You are a software security analyst specializing in vulnerability-fixing code changes.
TASK: Analyze the supplied vulnerable code, patch diff, and available post-fix and helper context. Extract directed security-relevant triples under BEFORE, DELTA, and AFTER, including supported inputs, operations, invocations, checks, predicates, dependencies, and restrictions. Distinguish directly observed relationships from relationships inferred from code and data/control-flow evidence. Do not infer validation guarantees without implementation evidence. Preserve distinct entities and use the same precise, scope-qualified identifier for the same program element across phases. Use file and method scope to distinguish entities; preserve case. Assign each entity exactly one consistent security-relevant type: untrusted_input, data_input, operation, invocation_site, validation_check, control_predicate, security_operation, security_constraint, dependency, state, output, helper. Omit unsupported relationships. Never use CWE/CVE identifiers or classifications.
OUTPUT: Return only JSON. Each phase (before, delta, after) contains an array of directed (Head, Relation, Tail, EvidenceStatus) triples represented by objects with keys head, relation, tail, evidence_status, and graph node attributes head_type, tail_type. EvidenceStatus is observed or inferred. Also return cross_phase_edges, an array of graph materialization attributes, each with source_phase, source_entity, relation, target_phase, target_entity, category, evidence_status. A corr edge connects identical scope-qualified, consistently typed entities across phases in before-to-delta-to-after order. A dep edge connects distinct entities in different phases only when supported by repair-related data flow or invocation evidence, with direction determined by the dependency. Use existing phase triple endpoints for all cross-phase edges. No placeholders; empty arrays are valid. All four top-level keys are required.'''


def _entity_id(entity):
    return re.sub(r"\s+", " ", str(entity).strip())


def validate_triples(data: Any, strict=False) -> dict:
    if not isinstance(data, dict):
        raise ValueError("triple output must be a JSON object")
    phase_keys = set(PHASES)
    required = phase_keys | ({"cross_phase_edges"} if strict else set())
    if not required.issubset(data) or set(data) - (phase_keys | {"cross_phase_edges", "_provenance"}):
        raise ValueError("invalid triple output keys")
    data.setdefault("cross_phase_edges", [])
    types = defaultdict(set)
    endpoints = set()
    fields = {"head", "relation", "tail", "evidence_status"}
    attributes = {"head_type", "tail_type"}
    for phase in PHASES:
        if not isinstance(data[phase], list) or len(data[phase]) > 200:
            raise ValueError(f"{phase} must contain at most 200 triples")
        for t in data[phase]:
            if not isinstance(t, dict) or not fields.issubset(t) or set(t) - (fields | attributes):
                raise ValueError("invalid triple fields")
            if strict and not attributes.issubset(t):
                raise ValueError("graph node type attributes are required")
            if any(not isinstance(t[k], str) or not t[k].strip() for k in fields):
                raise ValueError("triple fields must be non-empty strings")
            if t["evidence_status"] not in {"observed", "inferred"}:
                raise ValueError("invalid evidence_status")
            for role in ("head", "tail"):
                entity = _entity_id(t[role])
                endpoints.add((phase, entity))
                typ = t.get(role + "_type")
                if role + "_type" in t:
                    if not isinstance(typ, str) or typ not in NODE_TYPES:
                        raise ValueError("invalid security-relevant node type")
                    types[entity].add(typ)
    if any(len(values) > 1 for values in types.values()):
        raise ValueError("entity has inconsistent explicit node types")
    cross_fields = {"source_phase", "source_entity", "relation", "target_phase",
                    "target_entity", "category", "evidence_status"}
    if not isinstance(data["cross_phase_edges"], list) or len(data["cross_phase_edges"]) > 600:
        raise ValueError("cross_phase_edges must be an array of at most 600 edges")
    for e in data["cross_phase_edges"]:
        if not isinstance(e, dict) or set(e) != cross_fields:
            raise ValueError("invalid cross-phase edge fields")
        if any(not isinstance(e[k], str) or not e[k].strip() for k in cross_fields):
            raise ValueError("cross-phase fields must be non-empty strings")
        src, dst = e["source_phase"], e["target_phase"]
        source, target = _entity_id(e["source_entity"]), _entity_id(e["target_entity"])
        if src not in PHASES or dst not in PHASES or src == dst:
            raise ValueError("cross-phase edge must connect distinct phases")
        if e["category"] not in {"corr", "dep"} or e["evidence_status"] not in {"observed", "inferred"}:
            raise ValueError("invalid cross-phase category or provenance")
        if (src, source) not in endpoints or (dst, target) not in endpoints:
            raise ValueError("cross-phase edge endpoint is absent from phase triples")
        if e["category"] == "corr" and (source != target or PHASES.index(src) >= PHASES.index(dst)):
            raise ValueError("correspondence requires the same entity and forward phase order")
        if e["category"] == "dep" and source == target:
            raise ValueError("dependency requires distinct program entities")
    return data


def triple_json_schema() -> dict:
    triple={"type":"object","additionalProperties":False,
            "properties":{"head":{"type":"string"},"relation":{"type":"string"},
                "tail":{"type":"string"},"head_type":{"type":"string","enum":list(NODE_TYPES)},
                "tail_type":{"type":"string","enum":list(NODE_TYPES)},"evidence_status":{"type":"string","enum":["observed","inferred"]}},
            "required":["head","relation","tail","evidence_status","head_type","tail_type"]}
    cross={"type":"object","additionalProperties":False,
           "properties":{"source_phase":{"type":"string","enum":list(PHASES)},
             "source_entity":{"type":"string"},"relation":{"type":"string"},
             "target_phase":{"type":"string","enum":list(PHASES)},"target_entity":{"type":"string"},
             "category":{"type":"string","enum":["corr","dep"]},
             "evidence_status":{"type":"string","enum":["observed","inferred"]}},
           "required":["source_phase","source_entity","relation","target_phase","target_entity","category","evidence_status"]}
    return {"type":"object","additionalProperties":False,
            "properties":{"before":{"type":"array","items":triple},"delta":{"type":"array","items":triple},
                "after":{"type":"array","items":triple},"cross_phase_edges":{"type":"array","items":cross}},
            "required":["before","delta","after","cross_phase_edges"]}


def _infer_node_type(entity: str, relation: str) -> str:
    value = entity.lower()
    if any(token in value for token in ("untrusted", "external_input", "user_input", "attacker", "filename", "entry_name")):
        return "untrusted_input"
    if any(token in value for token in ("validate", "validation", "sanitize", "normaliz", "containment", "check")):
        return "validation_check"
    if any(token in value for token in ("predicate", "condition", "guard", "branch", "comparison")):
        return "control_predicate"
    if any(token in value for token in ("invoke", "invocation", "callsite", "call_site")):
        return "invocation_site"
    if any(token in value for token in ("helper", "method", "function")):
        return "helper"
    if any(token in value for token in ("write", "extract", "execute", "delete", "open", "resolve", "permission", "security")):
        return "security_operation"
    if any(token in value for token in ("input", "parameter", "argument", "source")):
        return "data_input"
    if any(token in value for token in ("output", "result", "return")):
        return "output"
    return "operation"


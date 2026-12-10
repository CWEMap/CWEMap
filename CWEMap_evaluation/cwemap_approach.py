#!/usr/bin/env python3
"""CWEMap V4.6: variable-depth CWE paths with optimized PVR, contrastive NERP and evidence-grounded HTR.

Pipeline:
    PVR -> PGC -> SEA(TCPEA -> NERP) -> HTR -> confidence score

Design constraints:
- Target CWE labels are never passed to PVR, PGC, TCPEA, or NERP.
- Retrieved-reference CWE paths are attached only AFTER TCPEA/NERP ranking,
  and are consumed only by HTR.
- PGC constructs BEFORE/DELTA/AFTER graphs using a fixed, deterministic
  program-relation vocabulary. The configured annotation provider supplies source-validated functional
  role annotations; it does not invent graph edges.
- TCPEA is phase-consistent, injective, directed, relation-preserving,
  non-induced subgraph matching with explicit search-budget diagnostics.
- NERP scores only completed TCPEA mappings using frozen CodeBERT node/edge
  embeddings. It does not inspect CWE paths or candidate CWE labels.
- HTR performs forward-only, frozen-taxonomy-constrained path decoding.
  There is no feedback loop, re-retrieval, or iterative rematching.
- PVR and PGC use bounded per-file/per-phase representations. Generated or
  bundled files are retained through changed-region extraction rather than
  being blindly discarded or allowed to dominate the patch representation.
- Exact duplicate selected file-phase content is represented once in retrieval
  and graph construction. Raw-source duplicates are separately audited without
  discarding distinct repair-conditioned excerpts.
- PVR file/phase budgets are measured with the same fast CodeBERT tokenizer used
  by the frozen encoder; graph and prompt budgets remain lexical-code budgets.
- Encoder chunking processes every overlapping subword chunk; it never samples
  or silently discards chunks.

The deterministic graph builder is deliberately lexical and conservative; it
is not claimed to be a full language parser or AST/data-flow analyzer.
"""
from __future__ import annotations

import argparse
import array
import bisect
import collections
import csv
import difflib
import hashlib
import json
import math
import os
import random
import re
import sys
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import networkx as nx
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer, TfidfVectorizer
from sklearn.metrics import f1_score, matthews_corrcoef

# Reproducibility infrastructure is deliberately external to the research
# algorithms. It records provenance and seeds RNGs without changing PVR/PGC/SEA/HTR.
from reproducibility import configure_determinism, write_preflight_manifest

PHASES = ("before", "delta", "after")
ROOT = "__ROOT__"
# V4.3.3 uses a new annotation namespace because PVR representation budgeting changed.
# It intentionally does not reuse V4.3 role-annotation caches.
# Preserve the historical graph/annotation schema identifier for exact DeepSeek replay.
# Provider/model isolation is enforced independently in the cache signature and provenance.
SCHEMA_VERSION = "cwemap-deepseek-v4.3.3-role-annotation-v1"
OPENAI_CACHE_SCHEMA_VERSION = "cwemap-openai-v1-role-annotation"
RUN_VERSION = "cwemap-deepseek-v4.6.1-option-b-integrated"
REPRODUCIBLE_PACKAGE_VERSION = "0.3.0-rc1"
UPSTREAM_PRODUCTION_SOURCE_SHA256 = "a7470ef74603238b815e9fb33476086cdb731c89ce2f72cf3af051f0d25f5ebd"
DEFAULT_DATA = Path("/home1/theo/CWEMap/Datasets/treevul_dataset")

# Representation controls are part of the run fingerprint and annotation-cache
# namespace. Defaults bound unusually large artifacts while leaving ordinary
# source patches unchanged whenever they fit within the budgets.
DEFAULT_REPRESENTATION_POLICY = {
    "pvr_file_tokens": 1024,
    "pvr_phase_tokens": 4096,
    "graph_file_tokens": 2048,
    "graph_phase_tokens": 10000,
    "generated_phase_tokens": 768,
    "prompt_file_tokens": 600,
    "prompt_phase_tokens": 3000,
    "generated_min_chars": 20000,
    "generated_long_line": 1000,
    "diff_window_tokens": 32,
    "diff_exact_token_limit": 8000,
    "max_diff_regions": 12,
    "diff_context_tokens": 24,
}

CODE_TOKEN_RE = re.compile(
    r'''//[^\r\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|'''
    r'''[A-Za-z_$][A-Za-z0-9_$]*|\d+(?:\.\d+)?|'''
    r'''===|!==|>>>?=?|<<=?|=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.|\+\+|--|[^\s]'''
)
SECURITY_HINT_RE = re.compile(
    r"\b(?:path|file|directory|root|archive|entry|extract|sanitize|canonical|normalize|"
    r"validate|check|verify|permission|access|auth|token|size|length|bound|limit|"
    r"index|offset|buffer|array|null|pointer|free|alloc|read|write|execute|"
    r"escape|traversal|symlink|resolve|contain|upload|download|input|user)\w*\b",
    re.I,
)
CONTROL_HINT_RE = re.compile(
    r"\b(?:if|else|for|while|switch|return|throw|try|catch|assert|require)\b|"
    r"==|!=|<=|>=|&&|\|\|",
    re.I,
)
GENERATED_PATH_PARTS = {
    "build", "dist", "vendor", "node_modules", "generated", "gen",
    "coverage", "target", "out", "minified", "webpack", "bundles",
}
GENERATED_MARKER_RE = re.compile(
    r"(?:generated by|do not edit|automatically generated|webpackbootstrap|"
    r"sourceMappingURL=|webpack://|rollup|vite build)", re.I,
)

# Fixed BEFORE API use. These labels are emitted only by deterministic rules.
NODE_KINDS = (
    "statement", "identifier", "function_call", "literal", "operator",
    "predicate", "patch_change",
)
FUNCTIONAL_ROLES = (
    "untrusted_input", "validation_check", "control_predicate",
    "security_operation", "state", "output", "helper", "unknown",
)
PROGRAM_RELATIONS = (
    "contains", "reads", "writes", "calls", "argument_to", "evaluates",
    "guards", "compares", "returns", "adds", "removes", "same_symbol",
)
INTRA_RELATIONS = frozenset({
    "contains", "reads", "writes", "calls", "argument_to", "evaluates",
    "guards", "compares", "returns",
})
CHANGE_RELATIONS = frozenset({"adds", "removes"})
IDENTITY_RELATIONS = frozenset({"same_symbol"})

# Cross-kind matching is allowed only when an explicit, source-validated
# functional role provides a correspondence. Program node kinds stay separate.
ROLE_COMPATIBILITY = {
    "untrusted_input": {"untrusted_input"},
    "validation_check": {"validation_check", "control_predicate"},
    "control_predicate": {"control_predicate", "validation_check"},
    "security_operation": {"security_operation"},
    "state": {"state"},
    "output": {"output"},
    "helper": {"helper"},
    "unknown": set(FUNCTIONAL_ROLES),
}

IDENTIFIER_RE = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b")
CALL_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
LITERAL_RE = re.compile(r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\b\d+(?:\.\d+)?\b)")
OPERATOR_RE = re.compile(r"==|!=|>=|<=|&&|\|\||(?<![=<>!])>(?![=])|(?<![=<>!])<(?![=])")
ASSIGN_RE = re.compile(r"(?<![=!<>])(?<![+\-*/%&|^])\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)?)\s*(?:=(?!=)|\+=|-=|\*=|/=|%=)")

KEYWORDS = set((
    "if else elif for while do switch case break continue return throw try catch finally "
    "new delete sizeof typeof instanceof class struct enum typedef public private protected "
    "static final const volatile unsigned signed void int long short char float double bool "
    "true false null nullptr NULL None self this super import from package using namespace "
    "include define return assert require ensure synchronized async await yield lambda "
    "def pass in is not and or as with except raise global nonlocal var let function "
    "extends implements interface override throws")
    .split()
)
CONTROL_WORDS = {"if", "while", "for", "switch", "assert", "require", "ensure"}


def sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:24]


def json_write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(path)


def scrub(text: str) -> str:
    text = re.sub(r"\bCVE-\d{4}-\d+\b", "[REDACTED_ID]", text, flags=re.I)
    text = re.sub(r"\bCWE[-_]?\d+\b", "[REDACTED_ID]", text, flags=re.I)
    text = re.sub(r"https?://\S+", "[REDACTED_URL]", text)
    return text


def normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def code_join(value: Any) -> str:
    if isinstance(value, list):
        return "\n".join(str(x) for x in value if x is not None)
    return str(value or "")


def count_code_tokens(text: str) -> int:
    """Count lexical code tokens without retaining a potentially huge token list."""
    return sum(1 for _ in CODE_TOKEN_RE.finditer(text or ""))


def _tokenizer_encode(tokenizer, text: str, return_offsets: bool = False):
    """Encode one string without special tokens, optionally returning character offsets."""
    kwargs = {"add_special_tokens": False, "truncation": False}
    if return_offsets:
        kwargs["return_offsets_mapping"] = True
    try:
        encoded = tokenizer(text or "", **kwargs)
    except (TypeError, NotImplementedError) as exc:
        if return_offsets:
            raise RuntimeError(
                "The PVR tokenizer must be a fast tokenizer supporting return_offsets_mapping. "
                "Load CodeBERT with AutoTokenizer.from_pretrained(..., use_fast=True)."
            ) from exc
        raise
    input_ids = encoded["input_ids"]
    offsets = encoded.get("offset_mapping") if return_offsets else None
    if input_ids and isinstance(input_ids[0], (list, tuple)):
        input_ids = input_ids[0]
    if return_offsets and offsets and isinstance(offsets[0], (list, tuple)) and offsets[0]             and isinstance(offsets[0][0], (list, tuple)):
        offsets = offsets[0]
    ids = [int(value) for value in input_ids]
    if not return_offsets:
        return ids, None
    if offsets is None or len(offsets) != len(ids):
        raise RuntimeError("Fast tokenizer did not return one character offset per subword token")
    clean_offsets = [(int(start), int(end)) for start, end in offsets]
    return ids, clean_offsets


def count_encoder_tokens(text: str, tokenizer=None) -> int:
    """Count exact encoder subwords; fall back to lexical tokens only without a tokenizer."""
    if tokenizer is None:
        return count_code_tokens(text)
    ids, _ = _tokenizer_encode(tokenizer, text, return_offsets=False)
    return len(ids)


def load_codebert_tokenizer(name: str):
    """Load only the fast tokenizer; no CodeBERT model weights are loaded."""
    if name == "hash":
        return None
    try:
        from transformers import AutoTokenizer
    except ImportError as exc:
        raise RuntimeError("CodeBERT token-aware representation requires transformers") from exc
    tokenizer = AutoTokenizer.from_pretrained(name, use_fast=True)
    if not getattr(tokenizer, "is_fast", False):
        raise RuntimeError(
            "CodeBERT PVR budgeting requires a fast tokenizer with character offsets; "
            "the selected tokenizer is not fast."
        )
    return tokenizer


def classify_file_record(file_name: str, before: str, after: str,
                         policy: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    """Conservatively identify likely generated/bundled artifacts from metadata and text shape."""
    policy = policy or DEFAULT_REPRESENTATION_POLICY
    normalized = str(file_name or "<unknown>").replace("\\", "/").lower()
    parts = [part for part in normalized.split("/") if part]
    suffix = Path(normalized).suffix.lower()
    combined = (before or "") + "\n" + (after or "")
    max_line = max((len(line) for line in combined.splitlines()), default=0)
    reasons: List[str] = []
    if any(part in GENERATED_PATH_PARTS for part in parts[:-1]):
        reasons.append("generated_directory")
    if re.search(r"\.(?:min|bundle)\.(?:js|mjs|cjs|css)$", normalized):
        reasons.append("minified_or_bundle_suffix")
    if Path(normalized).name in {"all.js", "vendor.js", "runtime.js", "polyfills.js"}:
        reasons.append("common_bundle_filename")
    if GENERATED_MARKER_RE.search(combined[:4000] + combined[-2000:]):
        reasons.append("generated_file_marker")
    if (len(combined) >= int(policy.get("generated_min_chars", 20000))
            and max_line >= int(policy.get("generated_long_line", 1000))):
        reasons.append("large_or_minified_line")
    if suffix in {".map", ".lock", ".snap"}:
        reasons.append("generated_or_machine_file_extension")
    return {
        "kind": "generated_artifact" if reasons else "source_or_text",
        "is_generated": bool(reasons),
        "reasons": reasons,
        "max_line_chars": max_line,
        "raw_chars": len(before or "") + len(after or ""),
    }


def _token_offsets(text: str) -> Tuple[List[str], List[int], List[int]]:
    matches = list(CODE_TOKEN_RE.finditer(text or ""))
    return ([m.group(0) for m in matches],
            [m.start() for m in matches],
            [m.end() for m in matches])


def _token_char_span(starts: Sequence[int], ends: Sequence[int],
                     start_token: int, end_token: int, text_length: int) -> Tuple[int, int]:
    if start_token >= end_token:
        point = starts[start_token] if start_token < len(starts) else text_length
        return point, point
    start_char = starts[start_token] if start_token < len(starts) else text_length
    end_char = ends[end_token - 1] if end_token - 1 < len(ends) else text_length
    return start_char, end_char


def _score_changed_region(before_text: str, after_text: str,
                          before_tokens: int, after_tokens: int) -> float:
    joined = (before_text or "") + "\n" + (after_text or "")
    security_hits = min(8, len(SECURITY_HINT_RE.findall(joined)))
    control_hits = min(8, len(CONTROL_HINT_RE.findall(joined)))
    size_score = math.log1p(max(before_tokens, after_tokens))
    return size_score + 4.0 * security_hits + 1.5 * control_hits


def _extract_changed_regions_exact(before: str, after: str, context_tokens: int) -> List[dict]:
    """Extract exact changed opcodes for bounded source files.

    autojunk=False avoids SequenceMatcher suppressing frequent tokens as anchors.
    Large/generated files are routed to rolling anchors before this function is called.
    """
    before_values, before_starts, before_ends = _token_offsets(before)
    after_values, after_starts, after_ends = _token_offsets(after)
    matcher = difflib.SequenceMatcher(None, before_values, after_values, autojunk=False)
    regions: List[dict] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        bi0, bi1 = max(0, i1 - context_tokens), min(len(before_values), i2 + context_tokens)
        aj0, aj1 = max(0, j1 - context_tokens), min(len(after_values), j2 + context_tokens)
        bs, be = _token_char_span(before_starts, before_ends, bi0, bi1, len(before))
        a_s, a_e = _token_char_span(after_starts, after_ends, aj0, aj1, len(after))
        b_text, a_text = before[bs:be], after[a_s:a_e]
        region = {
            "tag": tag,
            "before_text": b_text,
            "after_text": a_text,
            "before_tokens": i2 - i1,
            "after_tokens": j2 - j1,
            "before_context_start": bi0,
            "before_context_end": bi1,
            "after_context_start": aj0,
            "after_context_end": aj1,
            "merged_count": 1,
        }
        region["score"] = _score_changed_region(
            b_text, a_text, region["before_tokens"], region["after_tokens"])
        regions.append(region)
    return regions


def _rolling_token_index(text: str, window: int) -> Tuple[array.array, array.array, array.array, np.ndarray, np.ndarray]:
    """Build a compact rolling-hash index over every token window."""
    hashes = array.array("I")
    starts = array.array("I")
    ends = array.array("I")
    for match in CODE_TOKEN_RE.finditer(text or ""):
        hashes.append(zlib.crc32(match.group(0).encode("utf-8", errors="replace")) & 0xFFFFFFFF)
        starts.append(match.start())
        ends.append(match.end())
    n = len(hashes)
    if n < window:
        return hashes, starts, ends, np.empty(0, dtype=np.uint64), np.empty(0, dtype=np.int64)
    token_hashes = np.frombuffer(hashes, dtype=np.uint32).astype(np.uint64)
    count = n - window + 1
    modulus_base = np.uint64(1000003)
    rolling = np.zeros(count, dtype=np.uint64)
    for offset in range(window):
        rolling = rolling * modulus_base + token_hashes[offset:offset + count]
    unique, first_positions, frequencies = np.unique(
        rolling, return_index=True, return_counts=True)
    mask = frequencies == 1
    return hashes, starts, ends, unique[mask], first_positions[mask].astype(np.int64)


def _longest_increasing_anchor_pairs(before_unique: np.ndarray,
                                     before_positions: np.ndarray,
                                     after_unique: np.ndarray,
                                     after_positions: np.ndarray,
                                     before_hashes: array.array,
                                     after_hashes: array.array,
                                     window: int) -> List[Tuple[int, int]]:
    if not len(before_unique) or not len(after_unique):
        return []
    _common, before_indices, after_indices = np.intersect1d(
        before_unique, after_unique, assume_unique=True, return_indices=True)
    if not len(before_indices):
        return []
    candidates = sorted(
        ((int(before_positions[bi]), int(after_positions[ai]))
         for bi, ai in zip(before_indices, after_indices)),
        key=lambda item: item[0],
    )
    tails: List[int] = []
    tails_indices: List[int] = []
    previous = [-1] * len(candidates)
    for idx, (_before_pos, after_pos) in enumerate(candidates):
        slot = bisect.bisect_left(tails, after_pos)
        if slot == len(tails):
            tails.append(after_pos)
            tails_indices.append(idx)
        else:
            tails[slot] = after_pos
            tails_indices[slot] = idx
        if slot:
            previous[idx] = tails_indices[slot - 1]
    cursor = tails_indices[-1]
    ordered: List[Tuple[int, int]] = []
    while cursor >= 0:
        ordered.append(candidates[cursor])
        cursor = previous[cursor]
    ordered.reverse()
    result: List[Tuple[int, int]] = []
    last_before = last_after = -1
    for before_pos, after_pos in ordered:
        if before_pos < last_before + window or after_pos < last_after + window:
            continue
        if before_hashes[before_pos:before_pos + window] != after_hashes[after_pos:after_pos + window]:
            continue
        result.append((before_pos, after_pos))
        last_before, last_after = before_pos, after_pos
    return result


def _extract_changed_regions_rolling(before: str, after: str, window: int,
                                     context_tokens: int) -> Tuple[List[dict], bool, int]:
    """Align large files through unique token-window anchors and unmatched gaps."""
    b_hashes, b_starts, b_ends, b_unique, b_positions = _rolling_token_index(before, window)
    a_hashes, a_starts, a_ends, a_unique, a_positions = _rolling_token_index(after, window)
    b_count, a_count = len(b_hashes), len(a_hashes)
    anchors = _longest_increasing_anchor_pairs(
        b_unique, b_positions, a_unique, a_positions,
        b_hashes, a_hashes, window)
    gaps: List[Tuple[int, int, int, int]] = []
    cursor_b = cursor_a = 0
    for b_pos, a_pos in anchors:
        if b_pos > cursor_b or a_pos > cursor_a:
            gaps.append((cursor_b, b_pos, cursor_a, a_pos))
        cursor_b, cursor_a = b_pos + window, a_pos + window
    if cursor_b < b_count or cursor_a < a_count:
        gaps.append((cursor_b, b_count, cursor_a, a_count))
    if not anchors and not gaps and (b_count or a_count):
        gaps.append((0, b_count, 0, a_count))

    regions: List[dict] = []
    for bi0, bi1, ai0, ai1 in gaps:
        if bi0 == bi1 and ai0 == ai1:
            continue
        bi0c, bi1c = max(0, bi0 - context_tokens), min(b_count, bi1 + context_tokens)
        ai0c, ai1c = max(0, ai0 - context_tokens), min(a_count, ai1 + context_tokens)
        bs, be = _token_char_span(b_starts, b_ends, bi0c, bi1c, len(before))
        a_s, a_e = _token_char_span(a_starts, a_ends, ai0c, ai1c, len(after))
        b_text, a_text = before[bs:be], after[a_s:a_e]
        region = {
            "tag": "bounded_anchor_gap",
            "before_text": b_text,
            "after_text": a_text,
            "before_tokens": bi1 - bi0,
            "after_tokens": ai1 - ai0,
            "before_context_start": bi0c,
            "before_context_end": bi1c,
            "after_context_start": ai0c,
            "after_context_end": ai1c,
            "merged_count": 1,
        }
        region["score"] = _score_changed_region(
            b_text, a_text, region["before_tokens"], region["after_tokens"])
        regions.append(region)
    return regions, bool(anchors), len(anchors)


def _intervals_overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    """Treat zero-width insertion/deletion spans as points for overlap checks."""
    if a0 == a1:
        return b0 <= a0 <= b1
    if b0 == b1:
        return a0 <= b0 <= a1
    return max(a0, b0) <= min(a1, b1)


def _merge_overlapping_changed_regions(regions: List[dict], before: str,
                                       after: str) -> List[dict]:
    """Merge context-overlapping edits so one logical repair is not fragmented."""
    if len(regions) < 2:
        return regions
    b_values, b_starts, b_ends = _token_offsets(before)
    a_values, a_starts, a_ends = _token_offsets(after)
    ordered = sorted(regions, key=lambda r: (
        r["before_context_start"], r["after_context_start"],
        r["before_context_end"], r["after_context_end"]))
    merged: List[dict] = []
    for region in ordered:
        if not merged:
            merged.append(dict(region))
            continue
        prev = merged[-1]
        overlap_before = _intervals_overlap(
            prev["before_context_start"], prev["before_context_end"],
            region["before_context_start"], region["before_context_end"])
        overlap_after = _intervals_overlap(
            prev["after_context_start"], prev["after_context_end"],
            region["after_context_start"], region["after_context_end"])
        if not (overlap_before or overlap_after):
            merged.append(dict(region))
            continue
        prev["before_context_start"] = min(prev["before_context_start"], region["before_context_start"])
        prev["before_context_end"] = max(prev["before_context_end"], region["before_context_end"])
        prev["after_context_start"] = min(prev["after_context_start"], region["after_context_start"])
        prev["after_context_end"] = max(prev["after_context_end"], region["after_context_end"])
        prev["before_tokens"] += region["before_tokens"]
        prev["after_tokens"] += region["after_tokens"]
        prev["merged_count"] = int(prev.get("merged_count", 1)) + int(region.get("merged_count", 1))
        prev["tag"] = "merged_changed_regions"
        bs, be = _token_char_span(
            b_starts, b_ends, prev["before_context_start"], prev["before_context_end"], len(before))
        a_s, a_e = _token_char_span(
            a_starts, a_ends, prev["after_context_start"], prev["after_context_end"], len(after))
        prev["before_text"] = before[bs:be]
        prev["after_text"] = after[a_s:a_e]
        prev["score"] = _score_changed_region(
            prev["before_text"], prev["after_text"], prev["before_tokens"], prev["after_tokens"])
    return merged


def _select_changed_region_indices(regions: List[dict], max_regions: int) -> List[int]:
    """Guarantee boundary coverage, then greedily balance score and positional diversity."""
    n = len(regions)
    limit = max(1, int(max_regions))
    if n <= limit:
        return list(range(n))
    if limit == 1:
        return [max(range(n), key=lambda i: (regions[i]["score"], -i))]
    selected = [0, n - 1]
    max_score = max((float(r.get("score", 0.0)) for r in regions), default=1.0) or 1.0
    while len(selected) < limit:
        remaining = [i for i in range(n) if i not in selected]
        def rank(i):
            distance = min(abs(i - j) for j in selected) / max(1, n - 1)
            score = float(regions[i].get("score", 0.0))
            return (score + 0.30 * max_score * distance, score, -i)
        selected.append(max(remaining, key=rank))
    return selected


def extract_changed_regions(before: str, after: str,
                            policy: Optional[Dict[str, int]] = None,
                            tokenizer=None, phase_budget: Optional[int] = None) -> Dict[str, Any]:
    """Extract, merge, rank and jointly budget BEFORE/AFTER changed-region pairs.

    Exact diff is reserved for smaller files. Larger generated/minified files use
    rolling anchors, avoiding SequenceMatcher's autojunk behavior on repetitive bundles.
    Selected regions are budgeted as paired evidence; no later prefix truncation is used.
    """
    policy = policy or DEFAULT_REPRESENTATION_POLICY
    before, after = before or "", after or ""
    if before == after:
        return {"before": "", "after": "", "method": "identical_content",
                "total_regions": 0, "raw_region_count": 0, "selected_regions": 0,
                "before_tokens": count_code_tokens(before), "after_tokens": count_code_tokens(after),
                "anchor_fallback": False, "anchor_count": 0,
                "region_budget_truncated_count": 0, "region_budget_skipped_count": 0,
                "selected_region_ids": [],
                "region_selection_strategy": "none_identical_content"}
    before_count, after_count = count_code_tokens(before), count_code_tokens(after)
    exact_limit = int(policy.get("diff_exact_token_limit", 8000))
    context = int(policy.get("diff_context_tokens", 24))
    if max(before_count, after_count) <= exact_limit:
        raw_regions = _extract_changed_regions_exact(before, after, context)
        method = "token_sequence_matcher"
        anchor_fallback = False
        anchor_count = 0
    else:
        raw_regions, anchors_found, anchor_count = _extract_changed_regions_rolling(
            before, after, max(8, int(policy.get("diff_window_tokens", 32))), context)
        method = "rolling_token_anchor_diff"
        anchor_fallback = not anchors_found
    raw_region_count = len(raw_regions)
    regions = _merge_overlapping_changed_regions(raw_regions, before, after)
    if not regions:
        return {"before": "", "after": "", "method": method,
                "total_regions": 0, "raw_region_count": raw_region_count,
                "selected_regions": 0, "before_tokens": before_count,
                "after_tokens": after_count, "anchor_fallback": anchor_fallback,
                "anchor_count": anchor_count, "region_budget_truncated_count": 0,
                "region_budget_skipped_count": 0, "selected_region_ids": [],
                "region_selection_strategy": "none_no_changed_regions"}

    max_regions = max(1, int(policy.get("max_diff_regions", 12)))
    selected_order = _select_changed_region_indices(regions, max_regions)
    budget = int(phase_budget if phase_budget is not None else
                 policy.get("generated_phase_tokens", policy.get("generated_file_tokens", 768)))
    budget = max(1, budget)
    region_quota = max(1, min(4, max_regions, len(selected_order)))
    per_region_budget = max(1, budget // region_quota)
    accepted: Dict[int, Tuple[str, str]] = {}
    truncated_count = 0
    skipped_count = 0

    # Try the first and last regions first (the selector always includes both when possible),
    # then fill remaining capacity by score/diversity order. Accepted excerpts are emitted
    # chronologically after selection so phase alignment remains interpretable.
    for index in selected_order:
        region = regions[index]
        b_text, _bc, b_truncated = budget_code_text(
            region["before_text"], per_region_budget, tokenizer=tokenizer)
        a_text, _ac, a_truncated = budget_code_text(
            region["after_text"], per_region_budget, tokenizer=tokenizer)
        if not b_text.strip() and not a_text.strip():
            skipped_count += 1
            continue
        region_id = index + 1
        b_piece = f"/*R{region_id}*/\n{b_text}" if b_text.strip() else ""
        a_piece = f"/*R{region_id}*/\n{a_text}" if a_text.strip() else ""
        # Validate candidates in exactly the same chronological order
        # used by the final representation. Tokenization is not additive
        # across separately encoded regions and separators.
        proposed = dict(accepted)
        proposed[index] = (b_piece, a_piece)

        proposed_indices = sorted(proposed)

        candidate_before = "\n\n".join(
            proposed[i][0]
            for i in proposed_indices
            if proposed[i][0]
        )

        candidate_after = "\n\n".join(
            proposed[i][1]
            for i in proposed_indices
            if proposed[i][1]
        )

        if (count_encoder_tokens(candidate_before, tokenizer) > budget
                or count_encoder_tokens(candidate_after, tokenizer) > budget):
            skipped_count += 1
            continue

        if b_truncated or a_truncated:
            truncated_count += 1

        accepted[index] = (b_piece, a_piece)

    if not accepted:
        # Single-region fallback: reserve space for the region marker.
        best = max(range(len(regions)),
                   key=lambda i: (regions[i]["score"], -i))
        region = regions[best]

        def budget_region_side(source, region_id):
            if not source.strip():
                return "", 0, False

            marker = f"/*R{region_id}*/\n"
            marker_cost = count_encoder_tokens(marker, tokenizer)
            content_budget = max(0, budget - marker_cost)

            text, count, was_truncated = budget_code_text(
                source, content_budget, tokenizer=tokenizer
            )

            piece = marker + text if text.strip() else ""

            for _ in range(8):
                actual_count = count_encoder_tokens(piece, tokenizer)

                if actual_count <= budget:
                    return piece, actual_count, was_truncated

                overflow = actual_count - budget
                content_budget = max(0, content_budget - overflow - 1)

                text, count, was_truncated_new = budget_code_text(
                    source, content_budget, tokenizer=tokenizer
                )

                was_truncated = was_truncated or was_truncated_new
                piece = marker + text if text.strip() else ""

            # Last-resort safe fallback without the optional marker.
            text, count, truncated = budget_code_text(
                source, budget, tokenizer=tokenizer
            )

            if count_encoder_tokens(text, tokenizer) > budget:
                raise AssertionError(
                    "Single-region fallback exceeded its content budget"
                )

            return text, count, was_truncated or truncated

        b_piece, _bc, b_truncated = budget_region_side(
            region["before_text"], best + 1
        )

        a_piece, _ac, a_truncated = budget_region_side(
            region["after_text"], best + 1
        )

        if b_piece.strip() or a_piece.strip():
            accepted[best] = (b_piece, a_piece)
            truncated_count += int(b_truncated or a_truncated)

    accepted_indices = sorted(accepted)
    selected_ids = [index + 1 for index in accepted_indices]
    before_parts = [accepted[index][0] for index in accepted_indices if accepted[index][0]]
    after_parts = [accepted[index][1] for index in accepted_indices if accepted[index][1]]
    selected_before = "\n\n".join(before_parts)
    selected_after = "\n\n".join(after_parts)
    before_subwords = count_encoder_tokens(selected_before, tokenizer)
    after_subwords = count_encoder_tokens(selected_after, tokenizer)
    if before_subwords > budget or after_subwords > budget:
        raise AssertionError("V4.3.3 changed-region selector exceeded its per-phase budget")
    return {
        "before": selected_before,
        "after": selected_after,
        "method": method,
        "total_regions": len(regions),
        "raw_region_count": raw_region_count,
        "selected_regions": len(accepted),
        "before_tokens": before_count,
        "after_tokens": after_count,
        "anchor_fallback": anchor_fallback,
        "anchor_count": anchor_count,
        "region_budget_truncated_count": truncated_count,
        "region_budget_skipped_count": skipped_count,
        "selected_region_ids": selected_ids,
        "region_selection_strategy": "boundary_priority_score_diversity_joint_phase_budget",
        "region_side_budget": per_region_budget,
        "before_subwords": before_subwords,
        "after_subwords": after_subwords,
    }


def _window_score(block_text: str, token_count: int) -> float:
    security_hits = min(8, len(SECURITY_HINT_RE.findall(block_text)))
    control_hits = min(8, len(CONTROL_HINT_RE.findall(block_text)))
    lexical = [m.group(0).lower() for m in CODE_TOKEN_RE.finditer(block_text)]
    return (4.0 * security_hits + 1.5 * control_hits
            + math.log1p(len(set(lexical))) + math.log1p(token_count))


def _select_windows_under_budget(text: str, max_tokens: int,
                                 tokenizer=None) -> Tuple[str, int, bool]:
    """Greedily retain whole high-signal windows; never prefix-truncate selected windows."""
    if tokenizer is not None:
        input_ids, offsets = _tokenizer_encode(tokenizer, text, return_offsets=True)
        valid = [(start, end) for start, end in offsets if end > start]
        total = len(input_ids)
    else:
        _values, starts, ends = _token_offsets(text)
        valid = list(zip(starts, ends))
        total = len(valid)
    if total <= max_tokens:
        return text, total, False
    if not valid or max_tokens <= 0:
        return "", 0, bool(text)

    window_size = max(1, min(64, max_tokens))
    blocks: List[Tuple[float, int, int, int]] = []
    for block_index, token_start in enumerate(range(0, len(valid), window_size)):
        token_end = min(len(valid), token_start + window_size)
        char_start = valid[token_start][0]
        char_end = valid[token_end - 1][1]
        if char_end <= char_start:
            continue
        block_text = text[char_start:char_end]
        blocks.append((_window_score(block_text, token_end - token_start),
                       block_index, char_start, char_end))
    if not blocks:
        return "", 0, bool(text)

    endpoints = sorted({0, len(blocks) - 1},
                       key=lambda i: (-blocks[i][0], i))
    ranked = sorted(range(len(blocks)), key=lambda i: (-blocks[i][0], i))
    priority = endpoints + [i for i in ranked if i not in endpoints]
    selected: List[int] = []
    separator = "\n/* omitted windows */\n"

    def assemble(indices: Sequence[int]) -> str:
        ordered = sorted(indices)
        return separator.join(text[blocks[i][2]:blocks[i][3]] for i in ordered)

    for index in priority:
        candidate_indices = selected + [index]
        candidate = assemble(candidate_indices)
        candidate_count = count_encoder_tokens(candidate, tokenizer)
        if candidate_count <= max_tokens:
            selected.append(index)

    result = assemble(selected)
    selected_count = count_encoder_tokens(result, tokenizer)
    if selected_count > max_tokens:
        raise AssertionError("V4.3.3 window selector exceeded its exact token budget")
    return result, selected_count, True


def _budget_code_text_subwords(text: str, max_tokens: int, tokenizer) -> Tuple[str, int, bool]:
    """Select complete high-signal CodeBERT windows under an exact subword budget."""
    return _select_windows_under_budget(text or "", max(0, int(max_tokens)), tokenizer)


def budget_code_text(text: str, max_tokens: int, tokenizer=None) -> Tuple[str, int, bool]:
    """Bound code using exact CodeBERT subwords or lexical tokens without prefix loss."""
    text = text or ""
    max_tokens = max(0, int(max_tokens))
    if not text or max_tokens == 0:
        return "", 0, bool(text)
    return _select_windows_under_budget(text, max_tokens, tokenizer)


def clip_code_chars(text: str, max_chars: int) -> str:
    """Clip at a lexical token boundary so prompt excerpts do not cut identifiers."""
    text = text or ""
    max_chars = max(0, int(max_chars))
    if len(text) <= max_chars:
        return text
    end = 0
    for match in CODE_TOKEN_RE.finditer(text):
        if match.end() > max_chars:
            break
        end = match.end()
    if end == 0:
        return text[:max_chars]
    return text[:end]


def cwe_path(record: Dict[str, Any]) -> Tuple[str, ...]:
    """Return one unambiguous, complete CWE path; never repair malformed paths."""
    raw = record.get("path_list", [])
    if not isinstance(raw, list) or not raw:
        return ()
    candidates = [raw] if all(isinstance(x, str) for x in raw) else raw
    valid: List[Tuple[str, ...]] = []
    for candidate in candidates:
        if not isinstance(candidate, (list, tuple)) or not candidate:
            continue
        normalized = tuple(str(value).upper().strip() for value in candidate)
        # Reject the whole candidate if any identifier is malformed. Filtering
        # invalid elements would silently change hierarchy depth and meaning.
        if all(re.fullmatch(r"CWE-\d+", value) for value in normalized):
            valid.append(normalized)
    unique = set(valid)
    return next(iter(unique)) if len(unique) == 1 else ()

@dataclass
class Patch:
    key: str
    repo: str
    commit_id: str
    file_name: str
    before: str
    after: str
    label: Tuple[str, ...]
    split: str
    method_context: str = ""
    files: List[Dict[str, str]] = field(default_factory=list)
    representation_policy: Dict[str, int] = field(default_factory=dict, repr=False, compare=False)
    representation_tokenizer: Any = field(default=None, repr=False, compare=False)
    representation_tokenizer_name: str = field(default="", repr=False, compare=False)
    _analysis_cache: Dict[Tuple[str, str], List[dict]] = field(default_factory=dict, repr=False, compare=False)

    def file_records(self) -> List[Dict[str, str]]:
        """Return original per-file records; never overwrite or mutate source evidence."""
        if self.files:
            return self.files
        return [{"file_name": self.file_name or "<unknown>",
                 "before": self.before, "after": self.after,
                 "method_context": self.method_context}]

    def configure_representation(self, policy: Dict[str, int], tokenizer=None,
                                  tokenizer_name: str = "") -> None:
        """Attach run-specific budgets and the exact tokenizer used by the PVR encoder."""
        self.representation_policy = dict(policy)
        # Accept the V4.3.1 policy key as a compatibility alias while storing
        # the unambiguous V4.3.3 per-phase name internally.
        if "generated_file_tokens" in self.representation_policy:
            self.representation_policy["generated_phase_tokens"] = self.representation_policy["generated_file_tokens"]
        self.representation_tokenizer = tokenizer
        self.representation_tokenizer_name = str(tokenizer_name or "")
        self._analysis_cache.clear()

    def _policy(self) -> Dict[str, int]:
        merged = dict(DEFAULT_REPRESENTATION_POLICY)
        merged.update(self.representation_policy or {})
        return merged

    def analysis_file_records(self, purpose: str = "pvr") -> List[dict]:
        """Return bounded file views with raw-source and selected-view duplicate audits.

        Raw TreeVul records are immutable. Raw duplicates are recorded but are not
        automatically removed: distinct repair-conditioned excerpts must survive.
        Only byte-identical selected phase representations are deduplicated.
        """
        if purpose not in {"pvr", "graph", "prompt"}:
            raise ValueError("purpose must be pvr, graph, or prompt")
        policy = self._policy()
        policy_key = json.dumps(policy, sort_keys=True)
        cache_key = (purpose, policy_key)
        if cache_key in self._analysis_cache:
            return self._analysis_cache[cache_key]

        if purpose == "pvr":
            file_budget = int(policy["pvr_file_tokens"])
            phase_budget = int(policy["pvr_phase_tokens"])
        elif purpose == "graph":
            file_budget = int(policy["graph_file_tokens"])
            phase_budget = int(policy["graph_phase_tokens"])
        else:
            file_budget = int(policy["prompt_file_tokens"])
            phase_budget = int(policy["prompt_phase_tokens"])

        raw_records = self.file_records()
        file_count = max(1, len(raw_records))
        if purpose == "prompt":
            per_file_budget = file_budget
        else:
            per_file_budget = min(file_budget, max(1, phase_budget // file_count))
        budget_tokenizer = self.representation_tokenizer if purpose == "pvr" else None
        budget_counter = lambda value: count_encoder_tokens(value, budget_tokenizer)
        # The REPAIR phase contains both REMOVED and ADDED sides. Reserve header
        # and phase-label tokens before setting generated-file per-side budgets.
        repair_overhead = 0
        for raw_item in raw_records:
            raw_name = str(raw_item.get("file_name", "<unknown>") or "<unknown>")
            raw_before_text = str(raw_item.get("before", "") or "")
            raw_after_text = str(raw_item.get("after", "") or "")
            raw_class = classify_file_record(raw_name, raw_before_text, raw_after_text, policy)
            repair_overhead += budget_counter(
                f"FILE {raw_name} [{raw_class.get('kind', 'source_or_text')}]\nREMOVED\nADDED\n")
        if file_count > 1:
            repair_overhead += budget_counter("\n\n") * (file_count - 1)
        repair_side_budget = max(1, (phase_budget - repair_overhead) // (2 * file_count))
        seen_raw: Dict[str, Dict[str, str]] = {"before": {}, "after": {}, "context": {}}
        seen_selected: Dict[str, Dict[str, str]] = {"before": {}, "after": {}, "context": {}}
        output: List[dict] = []

        for item in raw_records:
            file_name = str(item.get("file_name", "<unknown>") or "<unknown>")
            raw_before = str(item.get("before", "") or "")
            raw_after = str(item.get("after", "") or "")
            raw_context = str(item.get("method_context", "") or "")
            classification = classify_file_record(file_name, raw_before, raw_after, policy)
            generated = classification["is_generated"]
            generated_phase_budget = int(policy.get(
                "generated_phase_tokens", policy.get("generated_file_tokens", 768)))
            effective_budget = (min(per_file_budget, generated_phase_budget, repair_side_budget)
                                if generated else per_file_budget)

            raw_phase_bodies = {"before": raw_before, "after": raw_after, "context": raw_context}
            raw_hashes: Dict[str, str] = {}
            raw_duplicate_info: Dict[str, str] = {}
            for phase_name, body in raw_phase_bodies.items():
                if not body.strip():
                    continue
                digest = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
                raw_hashes[phase_name] = digest
                if digest in seen_raw[phase_name]:
                    raw_duplicate_info[f"raw_duplicate_{phase_name}_of"] = seen_raw[phase_name][digest]
                else:
                    seen_raw[phase_name][digest] = file_name

            raw_before_token_count = count_code_tokens(raw_before)
            raw_after_token_count = count_code_tokens(raw_after)
            raw_context_token_count = count_code_tokens(raw_context)
            raw_before_budget_count = budget_counter(raw_before)
            raw_after_budget_count = budget_counter(raw_after)
            raw_context_budget_count = budget_counter(raw_context)

            changed = None
            if generated:
                if max(raw_before_budget_count, raw_after_budget_count) <= effective_budget:
                    before_source, after_source = raw_before, raw_after
                    context_source = ""
                    representation_method = "generated_small_preserved"
                else:
                    changed = extract_changed_regions(
                        raw_before, raw_after, policy,
                        tokenizer=budget_tokenizer, phase_budget=effective_budget)
                    before_source = changed["before"]
                    after_source = changed["after"]
                    context_source = ""
                    representation_method = changed["method"]
            else:
                before_source, after_source = raw_before, raw_after
                context_source = raw_context
                representation_method = "source_diff_bounded" if (
                    raw_before_budget_count > effective_budget
                    or raw_after_budget_count > effective_budget
                ) else "source_diff_full"

            before, before_budget_count, before_truncated = budget_code_text(
                before_source, effective_budget, tokenizer=budget_tokenizer)
            after, after_budget_count, after_truncated = budget_code_text(
                after_source, effective_budget, tokenizer=budget_tokenizer)
            context_budget = min(256, max(0, effective_budget // 4))
            context, context_budget_count, context_truncated = budget_code_text(
                context_source, context_budget, tokenizer=budget_tokenizer)
            before_count = count_code_tokens(before)
            after_count = count_code_tokens(after)
            context_count = count_code_tokens(context)
            before_subwords = before_budget_count if budget_tokenizer is not None else None
            after_subwords = after_budget_count if budget_tokenizer is not None else None
            context_subwords = context_budget_count if budget_tokenizer is not None else None

            selected_phase_bodies = {"before": before, "after": after, "context": context}
            selected_hashes = {
                phase_name: hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
                for phase_name, body in selected_phase_bodies.items() if body.strip()
            }
            selected_duplicate_info: Dict[str, str] = {}
            for phase_name, body in list(selected_phase_bodies.items()):
                if not body.strip():
                    continue
                digest = selected_hashes[phase_name]
                if digest in seen_selected[phase_name]:
                    selected_duplicate_info[f"duplicate_{phase_name}_of"] = seen_selected[phase_name][digest]
                    if phase_name == "before":
                        before, before_count = "", 0
                        before_subwords = 0 if before_subwords is not None else None
                    elif phase_name == "after":
                        after, after_count = "", 0
                        after_subwords = 0 if after_subwords is not None else None
                    else:
                        context, context_count = "", 0
                        context_subwords = 0 if context_subwords is not None else None
                else:
                    seen_selected[phase_name][digest] = file_name

            metadata = {
                **classification,
                "representation_method": representation_method,
                "raw_before_chars": len(raw_before),
                "raw_after_chars": len(raw_after),
                "raw_context_chars": len(raw_context),
                "raw_before_tokens": raw_before_token_count,
                "raw_after_tokens": raw_after_token_count,
                "raw_context_tokens": raw_context_token_count,
                "selected_before_tokens": before_count,
                "selected_after_tokens": after_count,
                "selected_context_tokens": context_count,
                "raw_before_subwords": raw_before_budget_count if budget_tokenizer is not None else None,
                "raw_after_subwords": raw_after_budget_count if budget_tokenizer is not None else None,
                "raw_context_subwords": raw_context_budget_count if budget_tokenizer is not None else None,
                "selected_before_subwords": before_subwords,
                "selected_after_subwords": after_subwords,
                "selected_context_subwords": context_subwords,
                "before_truncated": before_truncated,
                "after_truncated": after_truncated,
                "context_truncated": context_truncated,
                "raw_before_sha256": raw_hashes.get("before", ""),
                "raw_after_sha256": raw_hashes.get("after", ""),
                "raw_context_sha256": raw_hashes.get("context", ""),
                "selected_before_sha256": selected_hashes.get("before", ""),
                "selected_after_sha256": selected_hashes.get("after", ""),
                "selected_context_sha256": selected_hashes.get("context", ""),
                **raw_duplicate_info,
                **selected_duplicate_info,
            }
            if changed is not None:
                metadata.update({
                    "changed_region_count": changed["total_regions"],
                    "raw_changed_region_count": changed.get("raw_region_count", changed["total_regions"]),
                    "selected_changed_region_count": changed["selected_regions"],
                    "selected_region_ids": changed.get("selected_region_ids", []),
                    "region_budget_truncated_count": changed.get("region_budget_truncated_count", 0),
                    "region_budget_skipped_count": changed.get("region_budget_skipped_count", 0),
                    "region_selection_strategy": changed.get("region_selection_strategy", ""),
                    "region_side_budget": changed.get("region_side_budget", 0),
                    "diff_anchor_count": changed.get("anchor_count", 0),
                    "changed_region_before_tokens": changed["before_tokens"],
                    "changed_region_after_tokens": changed["after_tokens"],
                    "anchor_fallback": changed.get("anchor_fallback", False),
                })
            output.append({
                "file_name": file_name,
                "before": before,
                "after": after,
                "method_context": context,
                "representation": metadata,
            })

        self._analysis_cache[cache_key] = output
        return output

    def phase_text(self, phase: str, limit: Optional[int] = None,
                   purpose: str = "pvr") -> str:
        policy = self._policy()
        budget_tokenizer = self.representation_tokenizer if purpose == "pvr" else None
        records = self.analysis_file_records(purpose)
        phase_budget = int(policy.get({"pvr": "pvr_phase_tokens", "graph": "graph_phase_tokens",
                                      "prompt": "prompt_phase_tokens"}[purpose], 4096))
        file_budget = int(policy.get({"pvr": "pvr_file_tokens", "graph": "graph_file_tokens",
                                    "prompt": "prompt_file_tokens"}[purpose], 1024))
        generated_budget = int(policy.get(
            "generated_phase_tokens", policy.get("generated_file_tokens", 768)))

        # Reserve the actual header/phase-label cost before distributing the
        # REPAIR budget. This prevents a later whole-string truncation from
        # deleting the ADDED half of a selected repair.
        shared_side_budget = max(1, phase_budget // max(2, 2 * len(records)))
        if phase in {"repair", "delta"} and records:
            overhead = 0
            for item in records:
                name = item.get("file_name", "<unknown>")
                meta = item.get("representation", {})
                header = f"FILE {name} [{meta.get('kind', 'source_or_text')}]\nREMOVED\nADDED\n"
                overhead += count_encoder_tokens(header, budget_tokenizer)
            if len(records) > 1:
                overhead += count_encoder_tokens("\n\n", budget_tokenizer) * (len(records) - 1)
            content_budget = max(1, phase_budget - overhead)
            shared_side_budget = max(1, content_budget // (2 * len(records)))

        def build_chunks(side_budget_override: Optional[int] = None) -> List[str]:
            built = []
            for item in records:
                name = item.get("file_name", "<unknown>")
                meta = item.get("representation", {})
                file_kind = meta.get("kind", "source_or_text")
                if phase == "before":
                    body = item.get("before", "")
                elif phase == "after":
                    body = item.get("after", "")
                elif phase in {"repair", "delta"}:
                    if side_budget_override is None:
                        side_budget = shared_side_budget
                    else:
                        side_budget = side_budget_override
                    if meta.get("is_generated"):
                        side_budget = min(side_budget, generated_budget)
                    else:
                        side_budget = min(side_budget, max(1, file_budget // 2))
                    before_part, _before_count, _before_truncated = budget_code_text(
                        item.get("before", ""), side_budget, tokenizer=budget_tokenizer)
                    after_part, _after_count, _after_truncated = budget_code_text(
                        item.get("after", ""), side_budget, tokenizer=budget_tokenizer)
                    body = "REMOVED\n" + before_part + "\nADDED\n" + after_part
                elif phase == "context":
                    body = item.get("method_context", "")
                else:
                    raise ValueError(f"Unknown patch phase: {phase}")
                if body.strip():
                    built.append(f"FILE {name} [{file_kind}]\n{body}")
            return built

        chunks = build_chunks()
        text = "\n\n".join(chunks)
        actual_count = count_encoder_tokens(text, budget_tokenizer)
        if phase in {"repair", "delta"}:
            # If BPE boundary effects exceed the budget, reduce both sides
            # symmetrically and rebuild. Do not truncate a concatenated prefix.
            attempts = 0
            while actual_count > phase_budget and shared_side_budget > 1 and attempts < 20:
                shared_side_budget = max(1, shared_side_budget - max(1, shared_side_budget // 10))
                chunks = build_chunks(shared_side_budget)
                text = "\n\n".join(chunks)
                actual_count = count_encoder_tokens(text, budget_tokenizer)
                attempts += 1
            if actual_count > phase_budget:
                raise AssertionError(
                    f"V4.3.3 paired repair representation exceeds {phase_budget} tokens: {actual_count}")
        elif actual_count > phase_budget:
            text, _count, _truncated = budget_code_text(
                text, phase_budget, tokenizer=budget_tokenizer)

        if limit is None:
            return text
        if len(text) <= limit:
            return text
        # Character-bounded legacy views select whole file excerpts first.
        chunk_candidates = []
        for chunk in chunks:
            score = (4.0 * min(8, len(SECURITY_HINT_RE.findall(chunk)))
                     + 1.5 * min(8, len(CONTROL_HINT_RE.findall(chunk)))
                     + math.log1p(count_code_tokens(chunk)))
            chunk_candidates.append((score, chunk))
        max_files = max(1, min(len(chunk_candidates), max(1, limit // 140)))
        selected_chunks = [chunk for _score, chunk in sorted(
            chunk_candidates, key=lambda item: (-item[0], item[1][:120]))[:max_files]]
        per_chunk_chars = max(60, limit // max(1, len(selected_chunks)))
        bounded_chunks = [clip_code_chars(chunk, per_chunk_chars) for chunk in selected_chunks]
        result = "\n\n".join(bounded_chunks)
        return result[:limit]

    def semantic_text(self, limit: int = 1800) -> str:
        return scrub(self.phase_text("before", limit // 3) + "\n" +
                     self.phase_text("after", limit // 3) + "\n" +
                     self.phase_text("context", limit // 3))

    def transition_text(self, limit: Optional[int] = None) -> str:
        return scrub(self.phase_text("repair", limit))

    def structural_text(self) -> str:
        text = self.phase_text("before") + "\n" + self.phase_text("after")
        calls = re.findall(r"\b([A-Za-z_$][\w$]*)\s*\(", text)
        operators = re.findall(r"==|!=|>=|<=|&&|\|\||\b(?:if|for|while|return|throw|try|catch)\b", text)
        security_words = re.findall(
            r"\b(?:size|length|path|root|array|index|buffer|auth|verify|sanitize|check|valid|permission|access|null|pointer|free|alloc|read|write|file)\w*\b",
            text, re.I,
        )
        return " ".join(
            ["api_" + x.lower() for x in calls[:100]]
            + ["op_" + x.lower() for x in operators[:100]]
            + ["sec_" + x.lower() for x in security_words[:100]]
        ) or "empty_structure"

    def code_for_prompt(self, chars: int) -> Dict[str, Any]:
        records = self.analysis_file_records("prompt")
        candidates = []
        for item in records:
            before = item.get("before", "")
            after = item.get("after", "")
            context = item.get("method_context", "")
            meta = item.get("representation", {})
            combined = before + "\n" + after
            score = (4.0 * min(8, len(SECURITY_HINT_RE.findall(combined)))
                     + 1.5 * min(8, len(CONTROL_HINT_RE.findall(combined)))
                     + math.log1p(count_code_tokens(combined)))
            if meta.get("is_generated"):
                score -= 1.0
            if combined.strip() or context.strip():
                candidates.append((score, item))
        candidates.sort(key=lambda x: (-x[0], x[1].get("file_name", "")))
        max_files = max(1, min(len(candidates), max(1, int(chars) // 320)))
        selected = [item for _score, item in candidates[:max_files]]
        if not selected:
            return {"files": []}
        per_file_chars = max(120, int(chars) // len(selected))
        payload = []
        for item in selected:
            meta = item.get("representation", {})
            file_name = scrub(item.get("file_name", "<unknown>"))
            header_cost = min(140, len(file_name) + 70)
            body_budget = max(80, per_file_chars - header_cost)
            before_budget = max(32, body_budget // 2)
            after_budget = max(32, body_budget - before_budget - min(60, body_budget // 5))
            context_budget = min(60, max(0, body_budget - before_budget - after_budget))
            payload.append({
                "file_name": file_name,
                "file_kind": meta.get("kind", "source_or_text"),
                "representation_note": meta.get("representation_method", "source_diff_full"),
                "before_removed_lines": scrub(clip_code_chars(item.get("before", ""), before_budget)),
                "after_added_lines": scrub(clip_code_chars(item.get("after", ""), after_budget)),
                "available_method_context": scrub(clip_code_chars(item.get("method_context", ""), context_budget)),
            })
        return {
            "files": payload,
            "representation_note": (
                "V4.3.3 bounded excerpts; generated artifacts use merged, jointly budgeted changed-region pairs. "
                "Omitted content must not be inferred."
            ),
        }

    def representation_stats(self, purpose: str = "pvr") -> Dict[str, Any]:
        records = self.analysis_file_records(purpose)
        raw_files = self.file_records()
        raw_tokens = sum(count_code_tokens(str(x.get("before", "") or ""))
                         + count_code_tokens(str(x.get("after", "") or ""))
                         + count_code_tokens(str(x.get("method_context", "") or ""))
                         for x in raw_files)
        selected_tokens = sum(
            int(x.get("representation", {}).get("selected_before_tokens", 0))
            + int(x.get("representation", {}).get("selected_after_tokens", 0))
            + int(x.get("representation", {}).get("selected_context_tokens", 0))
            for x in records
        )
        budget_tokenizer = self.representation_tokenizer if purpose == "pvr" else None
        raw_subwords = (sum(
            int(x.get("representation", {}).get("raw_before_subwords") or 0)
            + int(x.get("representation", {}).get("raw_after_subwords") or 0)
            + int(x.get("representation", {}).get("raw_context_subwords") or 0)
            for x in records) if budget_tokenizer is not None else None)
        selected_subwords = (sum(
            int(x.get("representation", {}).get("selected_before_subwords") or 0)
            + int(x.get("representation", {}).get("selected_after_subwords") or 0)
            + int(x.get("representation", {}).get("selected_context_subwords") or 0)
            for x in records) if budget_tokenizer is not None else None)
        generated_files = sum(bool(x.get("representation", {}).get("is_generated")) for x in records)
        duplicate_phase_bodies = sum(
            1 for x in records for key in ("duplicate_before_of", "duplicate_after_of", "duplicate_context_of")
            if key in x.get("representation", {})
        )
        raw_duplicate_phase_bodies = sum(
            1 for x in records for key in (
                "raw_duplicate_before_of", "raw_duplicate_after_of", "raw_duplicate_context_of")
            if key in x.get("representation", {})
        )
        phase_names = ("before", "repair", "after", "context")
        phase_subwords = ({name: count_encoder_tokens(
            self.phase_text(name, purpose=purpose), budget_tokenizer)
            for name in phase_names} if budget_tokenizer is not None else None)
        phase_lexical_tokens = ({name: count_code_tokens(
            self.phase_text(name, purpose=purpose)) for name in phase_names}
            if budget_tokenizer is None else None)
        return {
            "file_count": len(raw_files),
            "generated_file_count": generated_files,
            "duplicate_phase_body_count": duplicate_phase_bodies,
            "selected_duplicate_phase_body_count": duplicate_phase_bodies,
            "raw_duplicate_phase_body_count": raw_duplicate_phase_bodies,
            "raw_code_tokens": raw_tokens,
            "selected_code_tokens": selected_tokens,
            "token_reduction_fraction": max(0.0, 1.0 - selected_tokens / raw_tokens) if raw_tokens else 0.0,
            "raw_code_subwords": raw_subwords,
            "selected_code_subwords": selected_subwords,
            "subword_reduction_fraction": (
                max(0.0, 1.0 - selected_subwords / raw_subwords)
                if raw_subwords else (0.0 if raw_subwords == 0 else None)
            ),
            "phase_subwords": phase_subwords,
            "phase_lexical_tokens": phase_lexical_tokens,
            "token_unit": "codebert_subwords" if budget_tokenizer is not None else "lexical_code_tokens",
            "tokenizer": self.representation_tokenizer_name if budget_tokenizer is not None else None,
            "files": [
                {"file_name": x.get("file_name"), **x.get("representation", {})}
                for x in records
            ],
        }


def read_rows(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"Missing TreeVul partition: {path}")
    if path.suffix.lower() == ".jsonl":
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    else:
        obj = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(obj, list):
            records = obj
        elif isinstance(obj, dict):
            records = next((obj[k] for k in ("data", "items", "records") if isinstance(obj.get(k), list)), None)
        else:
            records = None
    if not isinstance(records, list):
        raise ValueError(f"Expected JSON array of items in {path}")
    return records


def pick_patches(rows: List[Dict[str, Any]], split: str, n: int, seed: int,
                 used_commits: set) -> List[Patch]:
    """Select distinct commits while retaining every changed file in each commit.

    Records with conflicting complete CWE paths are excluded rather than
    silently assigning one file's label to the whole commit.
    """
    grouped: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        path = cwe_path(row)
        repo = str(row.get("repo", "")).strip()
        commit = str(row.get("commit_id", "")).strip()
        if not commit:
            continue
        key = f"{repo}::{commit}"
        if key in used_commits:
            continue
        removed = code_join(row.get("REM_DIFF"))
        added = code_join(row.get("ADD_DIFF"))
        if not removed.strip() and not added.strip():
            continue
        file_name = str(row.get("file_name", "<unknown>")).strip() or "<unknown>"
        context = code_join(row.get("method_context", row.get("context", "")))
        group = grouped.setdefault(key, {"repo": repo, "commit": commit, "labels": set(),
                                         "files": {}, "contexts": []})
        if path:
            group["labels"].add(path)
        bucket = group["files"].setdefault(file_name, {"before": [], "after": [], "contexts": []})
        for field_name, value in (("before", removed), ("after", added), ("contexts", context)):
            if value.strip() and value not in bucket[field_name]:
                bucket[field_name].append(value)
        if context.strip() and context not in group["contexts"]:
            group["contexts"].append(context)

    pool: List[Patch] = []
    conflicts = []
    for key, group in grouped.items():
        if len(group["labels"]) != 1:
            conflicts.append(key)
            continue
        files = []
        for file_name, item in sorted(group["files"].items()):
            files.append({
                "file_name": file_name,
                "before": "\n\n".join(item["before"]),
                "after": "\n\n".join(item["after"]),
                "method_context": "\n\n".join(item["contexts"]),
            })
        if not files:
            continue
        before = "\n\n".join(f"/* FILE: {x['file_name']} */\n{x['before']}" for x in files)
        after = "\n\n".join(f"/* FILE: {x['file_name']} */\n{x['after']}" for x in files)
        contexts = "\n\n".join(group["contexts"])
        names = [x["file_name"] for x in files]
        display_name = names[0] if len(names) == 1 else f"<MULTI_FILE:{len(names)}> " + " | ".join(names)
        pool.append(Patch(key, group["repo"], group["commit"], display_name,
                          before, after, next(iter(group["labels"])), split,
                          contexts, files=files))
    if conflicts:
        print(f"[{split}] excluded {len(conflicts)} commits with conflicting CWE paths", flush=True)
    random.Random(seed).shuffle(pool)
    if len(pool) < n:
        raise ValueError(f"{split}: only {len(pool)} distinct valid, label-consistent commits; requested {n}")
    chosen = pool[:n]
    used_commits.update(p.key for p in chosen)
    return chosen


class FrozenEncoder:
    """Frozen CodeBERT encoder; every overlapping subword chunk is processed."""
    def __init__(self, name: str, device: str, batch_size: int = 16,
                 max_length: int = 256, chunk_overlap: int = 64,
                 max_chunks_per_text: int = 32, tokenizer=None):
        self.name = name
        self.cache: Dict[str, np.ndarray] = {}
        self.batch_size = batch_size
        self.max_length = int(max_length)
        self.chunk_overlap = int(chunk_overlap)
        # Kept only for CLI/API compatibility with V4.3. It is deliberately
        # ignored: the encoder no longer samples or drops chunks.
        self.legacy_max_chunks_per_text_ignored = max_chunks_per_text
        self.chunk_stats = {
            "texts": 0, "chunks": 0, "total_chunks": 0,
            "max_chunks_per_text": 0, "max_tokens_per_text": 0,
            "chunked_texts": 0, "chunk_capped_texts": 0,
            "discarded_chunks": 0,
        }
        if self.max_length < 32 or self.chunk_overlap < 0 or self.chunk_overlap >= self.max_length - 8:
            raise ValueError("Invalid encoder chunk configuration")
        if name == "hash":
            self.hv = HashingVectorizer(n_features=2048, analyzer="char",
                                        ngram_range=(2, 4), alternate_sign=False, norm="l2")
            self.device = "cpu"
        else:
            try:
                import torch
                from transformers import AutoModel
            except ImportError as ex:
                raise RuntimeError("CodeBERT needs torch + transformers; see requirements_v43.txt") from ex
            self.torch = torch
            self.device = ("cuda" if device == "auto" and torch.cuda.is_available()
                           else ("cpu" if device == "auto" else device))
            print(f"Loading frozen encoder {name} on {self.device} ...", flush=True)
            self.tokenizer = tokenizer if tokenizer is not None else load_codebert_tokenizer(name)
            self.model = AutoModel.from_pretrained(name).to(self.device).eval()
            for parameter in self.model.parameters():
                parameter.requires_grad_(False)

    def _token_chunks(self, text: str) -> List[Tuple[List[int], int]]:
        """Create all overlapping chunks; the legacy max-chunks setting is not applied."""
        token_ids, _ = _tokenizer_encode(self.tokenizer, text, return_offsets=False)
        self.chunk_stats["max_tokens_per_text"] = max(
            self.chunk_stats["max_tokens_per_text"], len(token_ids))
        special = int(self.tokenizer.num_special_tokens_to_add(pair=False))
        content_limit = self.max_length - special
        step = max(1, content_limit - self.chunk_overlap)
        if not token_ids:
            token_ids = [self.tokenizer.unk_token_id or self.tokenizer.pad_token_id or 0]
        chunks = []
        for start in range(0, len(token_ids), step):
            content = token_ids[start:start + content_limit]
            if not content:
                continue
            built = self.tokenizer.build_inputs_with_special_tokens(content)
            chunks.append((built, len(content)))
        chunks = chunks or [(self.tokenizer.build_inputs_with_special_tokens(token_ids[:content_limit]),
                             min(len(token_ids), content_limit))]
        if len(chunks) > 1:
            self.chunk_stats["chunked_texts"] += 1
        self.chunk_stats["total_chunks"] += len(chunks)
        self.chunk_stats["max_chunks_per_text"] = max(
            self.chunk_stats["max_chunks_per_text"], len(chunks))
        # These counters remain in output for compatibility and must stay zero.
        return chunks

    def precompute(self, texts: Sequence[str]) -> None:
        missing = list(dict.fromkeys((text if text else "[EMPTY]") for text in texts
                                     if (text if text else "[EMPTY]") not in self.cache))
        if not missing:
            return
        if self.name == "hash":
            vectors = self.hv.transform(missing).toarray().astype(np.float32)
            for text, vector in zip(missing, vectors):
                self.cache[text] = vector
            return

        chunk_rows: List[Tuple[str, List[int], int]] = []
        counts = {}
        for text in missing:
            chunks = self._token_chunks(text)
            counts[text] = len(chunks)
            chunk_rows.extend((text, ids, weight) for ids, weight in chunks)
        self.chunk_stats["texts"] += len(missing)
        self.chunk_stats["chunks"] += len(chunk_rows)
        self.chunk_stats["max_chunks_per_text"] = max(
            self.chunk_stats["max_chunks_per_text"], max(counts.values(), default=0))

        accum: Dict[str, np.ndarray] = {}
        denom: Dict[str, float] = collections.defaultdict(float)
        for start in range(0, len(chunk_rows), self.batch_size):
            batch = chunk_rows[start:start + self.batch_size]
            features = [{"input_ids": ids} for _, ids, _ in batch]
            tokens = self.tokenizer.pad(features, padding=True, return_tensors="pt")
            tokens = {key: value.to(self.device) for key, value in tokens.items()}
            with self.torch.inference_mode():
                states = self.model(**tokens).last_hidden_state
                mask = tokens["attention_mask"].unsqueeze(-1)
                pooled = (states * mask).sum(1) / mask.sum(1).clamp(min=1)
                pooled = self.torch.nn.functional.normalize(pooled, p=2, dim=1)
            vectors = pooled.cpu().numpy().astype(np.float32)
            for (text, _ids, weight), vector in zip(batch, vectors):
                if text not in accum:
                    accum[text] = np.zeros_like(vector, dtype=np.float32)
                accum[text] += vector * float(weight)
                denom[text] += float(weight)
        for text in missing:
            vector = accum[text] / max(1.0, denom[text])
            norm = float(np.linalg.norm(vector))
            self.cache[text] = (vector / max(norm, 1e-12)).astype(np.float32)

    def vector(self, text: str) -> np.ndarray:
        key = text if text else "[EMPTY]"
        if key not in self.cache:
            self.precompute([key])
        return self.cache[key]

    def similarity(self, left: str, right: str) -> float:
        return float(np.clip(np.dot(self.vector(left), self.vector(right)), -1.0, 1.0))


class Retriever:
    """PVR: label-independent retrieval; vectorizers are fitted on TRAIN only."""
    def __init__(self, train: List[Patch], queries: List[Patch], encoder: FrozenEncoder):
        self.train = train
        self.train_keys = np.asarray([patch.key for patch in train], dtype=str)
        self.all = train + queries
        semantic = [patch.semantic_text() for patch in self.all]
        encoder.precompute(semantic)
        semantic_matrix = np.vstack([encoder.vector(text) for text in semantic])
        self.semantic = semantic_matrix @ semantic_matrix[:len(train)].T

        transitions = [patch.transition_text() for patch in self.all]
        structures = [patch.structural_text() for patch in self.all]
        self.patch_vectorizer = TfidfVectorizer(
            analyzer="char", ngram_range=(2, 4), max_features=12000, sublinear_tf=True
        )
        self.code_vectorizer = TfidfVectorizer(
            token_pattern=r"(?u)\b\w+\b", max_features=4000
        )
        self.patch_vectorizer.fit(transitions[:len(train)])
        self.code_vectorizer.fit(structures[:len(train)])
        train_transition = self.patch_vectorizer.transform(transitions[:len(train)])
        train_structure = self.code_vectorizer.transform(structures[:len(train)])
        self.patch_similarity = (
            self.patch_vectorizer.transform(transitions) @ train_transition.T
        ).toarray()
        self.code_similarity = (
            self.code_vectorizer.transform(structures) @ train_structure.T
        ).toarray()
        self.completeness = np.asarray([
            (bool(p.before.strip()) + bool(p.after.strip()) +
             bool(p.method_context.strip()) + bool(p.before.strip() or p.after.strip())) / 4.0
            for p in train
        ], dtype=float)
        train_sim = self.patch_similarity[:len(train), :].copy()
        np.fill_diagonal(train_sim, 0.0)
        self.redundancy = train_sim.max(axis=1) if len(train) > 1 else np.zeros(len(train))
        self.index = {patch.key: i for i, patch in enumerate(self.all)}

    def rank(self, patch: Patch, weights: Tuple[float, float, float, float, float],
             top_k: int) -> List[Tuple[Patch, float]]:
        index = self.index[patch.key]
        alpha, beta, gamma, delta, mu = weights
        score = (
            alpha * self.semantic[index]
            + beta * self.patch_similarity[index]
            + gamma * self.code_similarity[index]
            + delta * self.completeness
            - mu * self.redundancy
        )
        order = np.lexsort((self.train_keys, -score))
        return [(self.train[j], float(score[j])) for j in order
                if self.train[j].key != patch.key][:top_k]


class ProgramGraphBuilder:
    """Multi-file diff graph builder with optional Tree-sitter scope hints.

    The input remains diff-derived rather than a complete repository snapshot.
    Tree-sitter is used only to add best-effort lexical-scope identity to nodes;
    it does not turn these fragments into full AST/CFG/PDG representations.
    """
    SCOPE_TYPES = {
        "function_definition", "function_declaration", "method_definition",
        "method_declaration", "constructor_declaration", "function_item",
        "function", "method", "lambda_expression", "class_definition",
        "class_declaration", "class_specifier", "impl_item", "trait_item",
    }
    LANGUAGE_BY_SUFFIX = {
        ".py": "python", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp",
        ".cxx": "cpp", ".hpp": "cpp", ".java": "java", ".php": "php",
        ".js": "javascript", ".jsx": "javascript", ".ts": "typescript",
        ".tsx": "tsx", ".go": "go", ".rs": "rust", ".rb": "ruby",
        ".cs": "c_sharp", ".kt": "kotlin", ".swift": "swift", ".scala": "scala",
    }

    def __init__(self, max_lines_per_phase: int = 0, ast_mode: str = "auto"):
        if max_lines_per_phase < 0:
            raise ValueError("max_lines_per_phase must be >= 0; 0 means no line truncation")
        if ast_mode not in {"auto", "off", "require"}:
            raise ValueError("ast_mode must be auto, off, or require")
        self.max_lines_per_phase = max_lines_per_phase
        self.ast_mode = ast_mode
        self._parser_cache = {}
        self.ast_status = collections.Counter()

    def _scope_by_line(self, file_name: str, source: str) -> Dict[int, str]:
        """Best-effort scope IDs for diff-fragment lines; lexical fallback is explicit."""
        if self.ast_mode == "off":
            self.ast_status["disabled"] += 1
            return {}
        language = self.LANGUAGE_BY_SUFFIX.get(Path(file_name).suffix.lower())
        if not language:
            self.ast_status["unsupported_extension_fallback"] += 1
            if self.ast_mode == "require":
                raise RuntimeError(f"No Tree-sitter language mapping for {file_name}")
            return {}
        try:
            if language not in self._parser_cache:
                from tree_sitter_language_pack import get_parser
                self._parser_cache[language] = get_parser(language)
            parser = self._parser_cache[language]
            tree = parser.parse(source.encode("utf-8", errors="replace"))
        except Exception as exc:
            self.ast_status["parser_unavailable_or_failed"] += 1
            if self.ast_mode == "require":
                raise RuntimeError(f"Tree-sitter parser unavailable for {file_name}: {exc}") from exc
            return {}

        spans = []
        def visit(node):
            if node.type in self.SCOPE_TYPES:
                name = ""
                try:
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        name = source.encode("utf-8", errors="replace")[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="replace")
                except Exception:
                    name = ""
                if not name:
                    for child in node.children:
                        if child.type in {"identifier", "field_identifier", "type_identifier", "property_identifier"}:
                            name = source.encode("utf-8", errors="replace")[child.start_byte:child.end_byte].decode("utf-8", errors="replace")
                            break
                label = f"{node.type}:{normalize_ws(name) or 'anonymous'}"
                start_line = int(node.start_point.row) + 1
                end_line = int(node.end_point.row) + 1
                spans.append((start_line, end_line, max(1, end_line - start_line), label))
            for child in node.children:
                visit(child)
        visit(tree.root_node)
        if not spans:
            self.ast_status["parsed_no_scope_fallback"] += 1
            return {}
        lines = len(source.splitlines())
        result = {}
        for line_no in range(1, lines + 1):
            containing = [item for item in spans if item[0] <= line_no <= item[1]]
            if containing:
                result[line_no] = min(containing, key=lambda x: (x[2], x[0], x[3]))[3]
            else:
                result[line_no] = "module"
        self.ast_status["tree_sitter_scope"] += 1
        return result

    @staticmethod
    def _clean_line(raw: str) -> str:
        line = raw.rstrip("\r\n")
        if line.lstrip().startswith(("@@", "+++", "---")):
            return ""
        stripped = line.lstrip()
        if len(stripped) > 1 and stripped[0] in "+-" and stripped[1].isspace():
            line = stripped[1:]
        return line.strip()

    @staticmethod
    def _strip_comments(line: str, in_block_comment: bool) -> Tuple[str, bool]:
        """Remove comments without treating comment text as program identifiers."""
        output: List[str] = []
        index = 0
        quote: Optional[str] = None
        escaped = False
        while index < len(line):
            pair = line[index:index + 2]
            char = line[index]
            if in_block_comment:
                if pair == "*/":
                    in_block_comment = False
                    index += 2
                else:
                    index += 1
                continue
            if quote:
                output.append(char)
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
                index += 1
                continue
            if char in ("'", '"'):
                quote = char
                output.append(char)
                index += 1
                continue
            if pair == "//":
                break
            if pair == "/*":
                in_block_comment = True
                index += 2
                continue
            output.append(char)
            index += 1
        return "".join(output), in_block_comment

    @staticmethod
    def _add_node(graph: nx.MultiDiGraph, phase: str, kind: str, name: str,
                  *, action: str = "", unique_key: Optional[str] = None,
                  line_no: Optional[int] = None, file_name: str = "",
                  scope: str = "module") -> str:
        max_text = 1000 if kind == "statement" else 140
        clean_name = normalize_ws(name)[:max_text]
        local_key = unique_key if unique_key is not None else clean_name.lower()
        key = f"{file_name}|{scope}|{local_key}"
        node_id = f"{phase}:{kind}:{action}:{sha(key)[:12]}"
        if node_id not in graph:
            graph.add_node(
                node_id, phase=phase, node_kind=kind, name=clean_name,
                file_name=file_name, scope=scope,
                functional_role="unknown", role_provenance="none",
                role_evidence="", role_conflict=False, action=action,
                source_lines=[] if line_no is None else [line_no],
            )
        elif line_no is not None and line_no not in graph.nodes[node_id]["source_lines"]:
            graph.nodes[node_id]["source_lines"].append(line_no)
        return node_id

    @staticmethod
    def _add_edge(graph: nx.MultiDiGraph, src: str, dst: str, relation: str,
                  category: str, phase_src: str, phase_dst: str,
                  provenance: Optional[str] = None, line_no: int = 0) -> None:
        if relation not in PROGRAM_RELATIONS:
            raise ValueError(f"Unregistered program relation: {relation}")
        if provenance is None:
            provenance = "inferred" if relation in {"reads", "guards", "returns"} else "observed"
        fingerprint = f"{src}|{dst}|{category}|{relation}|{phase_src}|{phase_dst}"
        key = sha(fingerprint)[:12]
        if graph.has_edge(src, dst, key):
            return
        graph.add_edge(src, dst, key=key, category=category, relation=relation,
                       provenance=provenance, src_phase=phase_src,
                       dst_phase=phase_dst, source_line=line_no)

    @staticmethod
    def _split_arguments(text: str) -> List[str]:
        args: List[str] = []
        start = 0
        depth = 0
        quote: Optional[str] = None
        escaped = False
        for index, char in enumerate(text):
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
                continue
            if char in ("'", '"'):
                quote = char
            elif char in "([{":
                depth += 1
            elif char in ")]}" and depth:
                depth -= 1
            elif char == "," and depth == 0:
                args.append(text[start:index])
                start = index + 1
        tail = text[start:]
        if tail.strip():
            args.append(tail)
        return args

    def _parse_phase(self, graph: nx.MultiDiGraph, phase: str, source: str,
                     action: str = "", file_name: str = "",
                     scope_by_line: Optional[Dict[int, str]] = None) -> Dict[Tuple[str, str, str, str], str]:
        symbol_nodes: Dict[Tuple[str, str, str, str], str] = {}
        statement_nodes: List[str] = []
        raw_lines = source.splitlines()
        lines = raw_lines if self.max_lines_per_phase == 0 else raw_lines[:self.max_lines_per_phase]
        scope_by_line = scope_by_line or {}
        in_block_comment = False
        for line_no, raw in enumerate(lines, 1):
            scope = scope_by_line.get(line_no, "module")
            line = self._clean_line(raw)
            if not line:
                continue
            uncommented, in_block_comment = self._strip_comments(line, in_block_comment)
            if not uncommented.strip():
                continue
            # Preserve string/number literals as literal nodes, but mask them
            # before extracting identifiers, calls, predicates, and operators.
            code = LITERAL_RE.sub(" ", uncommented)
            if not code.strip() or code.strip() in {"{", "}", ";", "(", ")"}:
                continue
            statement = self._add_node(
                graph, phase, "statement", uncommented, action=action,
                unique_key=f"statement:{action}:{line_no}:{uncommented}", line_no=line_no,
                file_name=file_name, scope=scope,
            )
            statement_nodes.append(statement)

            calls = [(match.group(1), match.end()) for match in CALL_RE.finditer(code)
                     if match.group(1) not in CONTROL_WORDS]
            call_names = {name for name, _ in calls}
            call_nodes: Dict[str, str] = {}
            for name, _ in calls:
                call_node = self._add_node(graph, phase, "function_call", name,
                                           action=action, line_no=line_no,
                                           file_name=file_name, scope=scope)
                call_nodes[name] = call_node
                symbol_nodes[(file_name, scope, "function_call", name.lower())] = call_node
                self._add_edge(graph, statement, call_node, "contains", "program", phase, phase, line_no=line_no)
                self._add_edge(graph, statement, call_node, "calls", "program", phase, phase, line_no=line_no)

            assignment = ASSIGN_RE.search(code)
            lhs = None
            if assignment:
                lhs = assignment.group(1).replace(" ", "")
                # For member assignments, retain the final symbol as a lexical approximation.
                lhs = lhs.split(".")[-1]

            identifier_nodes: Dict[str, str] = {}
            for token in IDENTIFIER_RE.findall(code):
                if token in KEYWORDS or token in call_names:
                    continue
                if token not in identifier_nodes:
                    node = self._add_node(graph, phase, "identifier", token,
                                          action=action, line_no=line_no,
                                          file_name=file_name, scope=scope)
                    identifier_nodes[token] = node
                    symbol_nodes[(file_name, scope, "identifier", token.lower())] = node
                    self._add_edge(graph, statement, node, "contains", "program", phase, phase, line_no=line_no)
                    if token == lhs:
                        self._add_edge(graph, statement, node, "writes", "program", phase, phase, line_no=line_no)
                    else:
                        self._add_edge(graph, statement, node, "reads", "program", phase, phase, line_no=line_no)

            literals: List[str] = []
            for literal in LITERAL_RE.findall(uncommented):
                if literal not in literals:
                    literals.append(literal)
                node = self._add_node(graph, phase, "literal", literal,
                                      action=action, unique_key=f"literal:{literal.lower()}", line_no=line_no,
                                      file_name=file_name, scope=scope)
                self._add_edge(graph, statement, node, "contains", "program", phase, phase, line_no=line_no)

            operators = list(dict.fromkeys(OPERATOR_RE.findall(code)))
            operator_nodes: List[str] = []
            for operator in operators:
                node = self._add_node(graph, phase, "operator", operator,
                                      action=action, unique_key=f"operator:{operator}", line_no=line_no,
                                      file_name=file_name, scope=scope)
                operator_nodes.append(node)
                self._add_edge(graph, statement, node, "contains", "program", phase, phase, line_no=line_no)

            control = re.search(r"\b(if|while|for|switch|assert|require|ensure)\b", code)
            predicate_node = None
            if control:
                predicate_node = self._add_node(
                    graph, phase, "predicate", control.group(1), action=action,
                    unique_key=f"predicate:{control.group(1).lower()}", line_no=line_no,
                    file_name=file_name, scope=scope,
                )
                self._add_edge(graph, statement, predicate_node, "contains", "program", phase, phase, line_no=line_no)
                self._add_edge(graph, statement, predicate_node, "evaluates", "program", phase, phase, line_no=line_no)
                for call_node in call_nodes.values():
                    self._add_edge(graph, predicate_node, call_node, "guards", "program", phase, phase, line_no=line_no)
                for operator_node in operator_nodes:
                    self._add_edge(graph, predicate_node, operator_node, "compares", "program", phase, phase, line_no=line_no)

            # Deterministic argument-to-call links, based only on visible call text.
            for call_name, open_paren in calls:
                depth = 1
                close_paren = open_paren
                while close_paren < len(code) and depth:
                    if code[close_paren] == "(":
                        depth += 1
                    elif code[close_paren] == ")":
                        depth -= 1
                    close_paren += 1
                arg_text = code[open_paren:close_paren - 1] if close_paren > open_paren else ""
                call_node = call_nodes[call_name]
                for arg in self._split_arguments(arg_text):
                    for token in IDENTIFIER_RE.findall(arg):
                        if token in identifier_nodes:
                            self._add_edge(graph, identifier_nodes[token], call_node,
                                           "argument_to", "program", phase, phase, line_no=line_no)

            if re.search(r"\breturn\b", code):
                for node in identifier_nodes.values():
                    self._add_edge(graph, statement, node, "returns", "program", phase, phase, line_no=line_no)

        return symbol_nodes

    def build(self, patch: Patch, annotations: List[dict]) -> nx.MultiDiGraph:
        graph = nx.MultiDiGraph()
        graph.graph["schema_version"] = SCHEMA_VERSION
        graph.graph["program_relation_vocabulary"] = list(PROGRAM_RELATIONS)
        graph.graph["builder"] = "v43_bounded_multi_file_lexical_with_optional_tree_sitter_scope"
        graph.graph["source_representation"] = (
            "bounded diff-derived REM_DIFF/ADD_DIFF; generated artifacts use selected changed regions; "
            "not full pre/post program snapshots"
        )
        graph.graph["max_lines_per_phase"] = self.max_lines_per_phase
        graph.graph["file_count"] = len(patch.file_records())
        graph.graph["representation_policy"] = patch._policy()
        graph.graph["representation_stats"] = patch.representation_stats("graph")

        before_symbols: Dict[Tuple[str, str, str, str], str] = {}
        after_symbols: Dict[Tuple[str, str, str, str], str] = {}
        removed_symbols: Dict[Tuple[str, str, str, str], str] = {}
        added_symbols: Dict[Tuple[str, str, str, str], str] = {}
        seen_phase_content: Dict[str, set] = {
            "before": set(), "after": set(), "removed": set(), "added": set()
        }
        duplicate_phase_count = 0
        analyzed_records = patch.analysis_file_records("graph")
        graph.graph["analyzed_file_count"] = len(analyzed_records)
        for file_item in analyzed_records:
            file_name = file_item.get("file_name", "<unknown>")
            before = file_item.get("before", "")
            after = file_item.get("after", "")
            before_hash = sha(before) if before.strip() else ""
            after_hash = sha(after) if after.strip() else ""
            if before_hash and before_hash not in seen_phase_content["before"]:
                seen_phase_content["before"].add(before_hash)
                before_scope = self._scope_by_line(file_name, before)
                before_symbols.update(self._parse_phase(graph, "before", before,
                                                         file_name=file_name, scope_by_line=before_scope))
            elif before_hash:
                duplicate_phase_count += 1
                before_scope = {}
            else:
                before_scope = {}
            if after_hash and after_hash not in seen_phase_content["after"]:
                seen_phase_content["after"].add(after_hash)
                after_scope = self._scope_by_line(file_name, after)
                after_symbols.update(self._parse_phase(graph, "after", after,
                                                        file_name=file_name, scope_by_line=after_scope))
            elif after_hash:
                duplicate_phase_count += 1
                after_scope = {}
            else:
                after_scope = {}
            if before_hash and before_hash not in seen_phase_content["removed"]:
                seen_phase_content["removed"].add(before_hash)
                removed_symbols.update(self._parse_phase(graph, "delta", before, action="removed",
                                                          file_name=file_name, scope_by_line=before_scope))
            elif before_hash:
                duplicate_phase_count += 1
            if after_hash and after_hash not in seen_phase_content["added"]:
                seen_phase_content["added"].add(after_hash)
                added_symbols.update(self._parse_phase(graph, "delta", after, action="added",
                                                        file_name=file_name, scope_by_line=after_scope))
            elif after_hash:
                duplicate_phase_count += 1

            change_node = self._add_node(graph, "delta", "patch_change", "patch repair",
                                         unique_key=f"patch_change:{file_name}",
                                         file_name=file_name, scope="file")
            for node, attr in list(graph.nodes(data=True)):
                if (attr.get("phase") == "delta" and attr.get("node_kind") == "statement"
                        and attr.get("file_name") == file_name):
                    relation = "removes" if attr.get("action") == "removed" else "adds"
                    self._add_edge(graph, change_node, node, relation, "change", "delta", "delta",
                                   line_no=(attr.get("source_lines") or [0])[0])

        # Identity is file- and scope-local; equal symbol names in different files/scopes
        # are never merged into one program entity.
        def identity(src_map, dst_map, src_phase: str, dst_phase: str) -> None:
            for symbol in sorted(set(src_map) & set(dst_map)):
                src, dst = src_map[symbol], dst_map[symbol]
                self._add_edge(graph, src, dst, "same_symbol", "identity",
                               src_phase, dst_phase)
        identity(before_symbols, after_symbols, "before", "after")
        identity(before_symbols, removed_symbols, "before", "delta")
        identity(added_symbols, after_symbols, "delta", "after")
        graph.graph["ast_scope_status"] = dict(self.ast_status)
        graph.graph["deduplicated_file_phase_count"] = duplicate_phase_count
        self._apply_annotations(graph, patch, annotations)
        return graph

    @staticmethod
    def _apply_annotations(graph: nx.MultiDiGraph, patch: Patch, annotations: List[dict]) -> None:
        file_sources = {}
        for item in patch.analysis_file_records("graph"):
            file_name = item.get("file_name", "<unknown>")
            file_sources[file_name] = {
                "before": item.get("before", ""),
                "after": item.get("after", ""),
            }
        proposals: Dict[str, set] = collections.defaultdict(set)
        evidence_by_node: Dict[str, List[str]] = collections.defaultdict(list)
        for item in annotations:
            phase = item.get("phase")
            entity = normalize_ws(item.get("entity", ""))
            role = item.get("role", "unknown")
            quote = normalize_ws(item.get("evidence", ""))
            annotation_file = str(item.get("file_name", "")).strip()
            if phase not in PHASES or role not in FUNCTIONAL_ROLES or role == "unknown":
                continue
            if not entity or len(entity) > 100 or not quote:
                continue
            if not re.search(r"(?<![A-Za-z0-9_$])" + re.escape(entity) + r"(?![A-Za-z0-9_$])", quote):
                continue
            for node, attr in graph.nodes(data=True):
                if attr.get("phase") != phase:
                    continue
                file_name = attr.get("file_name", "")
                if annotation_file and file_name != annotation_file:
                    continue
                if attr.get("name", "").casefold() != entity.casefold():
                    continue
                if attr.get("node_kind") not in {"identifier", "function_call", "predicate"}:
                    continue
                source_pair = file_sources.get(file_name, {})
                if phase == "before":
                    source = source_pair.get("before", "")
                elif phase == "after":
                    source = source_pair.get("after", "")
                elif attr.get("action") == "removed":
                    source = source_pair.get("before", "")
                elif attr.get("action") == "added":
                    source = source_pair.get("after", "")
                else:
                    source = source_pair.get("before", "") + "\n" + source_pair.get("after", "")
                if normalize_ws(quote).casefold() not in normalize_ws(source).casefold():
                    continue
                proposals[node].add(role)
                evidence_by_node[node].append(quote)
        for node, roles in proposals.items():
            if len(roles) == 1:
                graph.nodes[node]["functional_role"] = next(iter(roles))
                graph.nodes[node]["role_provenance"] = "model_source_validated_inference"
                graph.nodes[node]["role_evidence"] = " | ".join(sorted(set(evidence_by_node[node])))[:500]
            else:
                graph.nodes[node]["functional_role"] = "unknown"
                graph.nodes[node]["role_provenance"] = "conflicting_annotations"
                graph.nodes[node]["role_conflict"] = True
                graph.nodes[node]["role_evidence"] = " | ".join(sorted(set(evidence_by_node[node])))[:500]


SYSTEM_PROMPT = """You are a cautious program-analysis annotator. Return ONLY one JSON object.
The supplied text contains one or more bounded changed-file excerpts, removed
pre-fix code, added post-fix code, and optional method context. Some files may be
generated/bundled artifacts represented by selected changed regions rather than
complete files. CWE/CVE labels and candidate weakness paths are intentionally
absent. Each annotation must include the exact
file_name shown in the input so repeated identifiers across files are not confused.
Do NOT create graph edges, data-flow claims, call relationships, or nodes.
Your ONLY task is to annotate the functional role of exact code entities that are
visible in the supplied removed/added excerpts. Never infer omitted code, missing
helper implementations, or behavior outside the shown excerpts. Method context may help interpretation,
but do not annotate entities that occur only in context. Each annotation must quote
a short exact source substring in `evidence`; the entity must occur verbatim as a token in that quote.
Allowed phases: before, delta, after.
Allowed roles: untrusted_input, validation_check, control_predicate,
security_operation, state, output, helper.
Use untrusted_input only when the shown code explicitly supports an externally
controlled or otherwise untrusted source. Use validation_check only for an actual
check/validation operation visible in the snippet. Use security_operation only
when the operation's security-relevant function is evident from the code shown.
Do not infer missing helper implementations or surrounding control/data flow.
Prefer no annotation over a speculative annotation. Return at most 30 annotations.
JSON shape:
{"annotations":[{"file_name":"src/file.c","phase":"before","entity":"userPath",
"role":"untrusted_input","evidence":"open_file(userPath);",
"rationale":"The value is passed to a file-opening call."}]}
"""


class Extractor:
    """Source-grounded role annotation extractor with isolated provider caches.

    DeepSeek behavior is retained for historical replay. OpenAI uses the Responses
    API with strict Structured Outputs, account-scoped model discovery, and an
    explicit preferred/fallback model policy.
    """
    OPENAI_DEFAULT_PRIORITY = ("o4-mini", "gpt-5-mini")

    def __init__(self, backend: str, model: Optional[str], cache_dir: Path,
                 prompt_chars: int, cache_only: bool = False):
        self.backend = backend
        self.requested_model = model or ("auto" if backend == "openai" else "deepseek-v4-flash")
        self.model = self.requested_model
        self.cache = cache_dir
        self.cache.mkdir(parents=True, exist_ok=True)
        self.prompt_chars = prompt_chars
        self.cache_only = cache_only
        self.calls = 0
        self.cached = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.total_tokens = 0
        self.model_selection = {"requested": self.requested_model, "selected": self.model,
                                "policy": "not_applicable", "available_candidates": []}

        if backend == "deepseek" and not cache_only:
            key = os.environ.get("DEEPSEEK_API_KEY")
            if not key:
                raise RuntimeError("Set DEEPSEEK_API_KEY before --backend deepseek. No mock fallback is permitted.")
            try:
                from openai import OpenAI
            except ImportError as ex:
                raise RuntimeError("Install the OpenAI SDK: pip install 'openai>=2.0.0'") from ex
            self.client = OpenAI(api_key=key, base_url="https://api.deepseek.com",
                                 timeout=120.0, max_retries=2)

        elif backend == "openai" and not cache_only:
            key = os.environ.get("OPENAI_API_KEY")
            if not key:
                raise RuntimeError("Set OPENAI_API_KEY before --backend openai. No mock fallback is permitted.")
            try:
                from openai import OpenAI
            except ImportError as ex:
                raise RuntimeError("Install the OpenAI SDK: pip install 'openai>=2.0.0'") from ex
            self.client = OpenAI(api_key=key, timeout=180.0, max_retries=2)
            self.model = self._resolve_openai_model(self.requested_model)
        elif backend == "openai" and cache_only:
            # Cache-only mode must use the exact model namespace used to create entries.
            resolved = os.environ.get("OPENAI_RESOLVED_MODEL")
            if self.requested_model == "auto":
                if not resolved:
                    raise RuntimeError("For OpenAI --cache-only runs, pass --model <resolved-model> or set OPENAI_RESOLVED_MODEL after running tools/check_openai_models.py.")
                self.model = resolved

        elif backend not in {"deepseek", "openai", "mock"}:
            raise ValueError(f"Unsupported annotation backend: {backend}")

    def _resolve_openai_model(self, requested: str) -> str:
        """Resolve against models visible to this API key; never assume availability."""
        try:
            page = self.client.models.list()
            records = list(page)
        except Exception as exc:
            raise RuntimeError(f"Could not verify OpenAI model availability with this API key: {exc}") from exc
        available = {}
        for item in records:
            model_id = getattr(item, "id", None)
            shutdown_date = getattr(item, "shutdown_date", None)
            if model_id:
                available[str(model_id)] = shutdown_date
        active = [m for m, shutdown in available.items() if not shutdown]
        if requested and requested != "auto":
            if requested not in active:
                raise RuntimeError(
                    f"Requested OpenAI model '{requested}' is not listed as active for this API key. "
                    f"Active preferred candidates: {[m for m in self.OPENAI_DEFAULT_PRIORITY if m in active]}. "
                    "Run tools/check_openai_models.py or use --model auto."
                )
            selected = requested
            policy = "explicit_model_verified_by_models_list"
        else:
            priority_text = os.environ.get("OPENAI_MODEL_PRIORITY", ",".join(self.OPENAI_DEFAULT_PRIORITY))
            priority = tuple(x.strip() for x in priority_text.split(",") if x.strip())
            selected = next((m for m in priority if m in active), None)
            if not selected:
                raise RuntimeError(
                    "No preferred OpenAI annotation model is available to this API key. "
                    f"Configured priority={priority}; active candidates include={active[:30]}. "
                    "Set OPENAI_MODEL_PRIORITY to an explicitly approved model list."
                )
            policy = "first_active_model_in_configured_priority"
        self.model_selection = {"requested": requested, "selected": selected,
                                "policy": policy,
                                "priority": list(self.OPENAI_DEFAULT_PRIORITY),
                                "available_candidates": [m for m in self.OPENAI_DEFAULT_PRIORITY if m in active]}
        print(f"OpenAI model selected: {selected} ({policy})", flush=True)
        return selected

    @staticmethod
    def _openai_annotation_schema() -> dict:
        return {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "annotations": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "file_name": {"type": "string"},
                            "phase": {"type": "string", "enum": ["before", "delta", "after"]},
                            "entity": {"type": "string"},
                            "role": {"type": "string", "enum": ["untrusted_input", "validation_check", "control_predicate", "security_operation", "state", "output", "helper"]},
                            "evidence": {"type": "string"},
                            "rationale": {"type": "string"}
                        },
                        "required": ["file_name", "phase", "entity", "role", "evidence", "rationale"]
                    }
                }
            },
            "required": ["annotations"]
        }

    def _call_openai(self, prompt_input: dict, patch: Patch) -> dict:
        last_error: Optional[Exception] = None
        for attempt in range(3):
            try:
                response = self.client.responses.create(
                    model=self.model,
                    input=[
                        {"role": "system", "content": SYSTEM_PROMPT + "\nReturn only the JSON object matching the required schema."},
                        {"role": "user", "content": json.dumps(prompt_input, ensure_ascii=False)}
                    ],
                    text={"format": {
                        "type": "json_schema",
                        "name": "cwemap_role_annotations",
                        "strict": True,
                        "schema": self._openai_annotation_schema()
                    }},
                    reasoning={"effort": "low"},
                    max_output_tokens=4096,
                    store=False
                )
                status = getattr(response, "status", "completed")
                if status != "completed":
                    details = getattr(response, "incomplete_details", None)
                    raise ValueError(f"OpenAI response status={status}; incomplete_details={details}")
                content = getattr(response, "output_text", None)
                if not content or not content.strip():
                    raise ValueError("OpenAI returned empty structured output (possible refusal or incomplete response)")
                result = json.loads(content)
                validate_annotations(result)
                usage = getattr(response, "usage", None)
                input_tokens = int(getattr(usage, "input_tokens", 0) or 0)
                output_tokens = int(getattr(usage, "output_tokens", 0) or 0)
                self.input_tokens += input_tokens
                self.output_tokens += output_tokens
                self.total_tokens += input_tokens + output_tokens
                self.calls += 1
                return result, {"input_tokens": input_tokens, "output_tokens": output_tokens,
                                "total_tokens": input_tokens + output_tokens}
            except Exception as exc:
                last_error = exc
                if attempt < 2:
                    time.sleep(min(2 ** (attempt + 1), 8))
        raise RuntimeError(f"OpenAI annotation failed for {patch.key} using {self.model}: {last_error}") from last_error

    def extract(self, patch: Patch, *, force: bool = False) -> Dict[str, Any]:
        prompt_input = patch.code_for_prompt(self.prompt_chars)
        provider_schema = OPENAI_CACHE_SCHEMA_VERSION if self.backend == "openai" else SCHEMA_VERSION
        signature = sha(json.dumps([provider_schema, self.backend, self.model, prompt_input],
                                   sort_keys=True, ensure_ascii=False))
        cache_path = self.cache / f"{signature}.json"
        if cache_path.is_file() and not force:
            try:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                validate_annotations(cached)
                self.cached += 1
                return cached
            except Exception:
                # A malformed cache entry is isolated to its own provider/model namespace.
                cache_path.unlink(missing_ok=True)
        if self.cache_only:
            raise RuntimeError(f"Annotation cache miss for {patch.key}; --cache-only prevents API billing. Expected {cache_path}")
        if self.backend == "mock":
            result = {"annotations": []}
            usage = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
        elif self.backend == "openai":
            result, usage = self._call_openai(prompt_input, patch)
        else:
            last_error: Optional[Exception] = None
            for attempt in range(3):
                try:
                    response = self.client.chat.completions.create(
                        model=self.model,
                        messages=[
                            {"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": json.dumps(prompt_input, ensure_ascii=False)},
                        ],
                        response_format={"type": "json_object"},
                        temperature=0.0, max_tokens=4096, stream=False,
                        extra_body={"thinking": {"type": "disabled"}},
                    )
                    choice = response.choices[0]
                    if choice.finish_reason != "stop":
                        raise ValueError(f"DeepSeek response ended with {choice.finish_reason}")
                    content = choice.message.content or ""
                    if not content.strip():
                        raise ValueError("DeepSeek returned empty JSON content")
                    result = json.loads(content)
                    validate_annotations(result)
                    self.calls += 1
                    u = getattr(response, "usage", None)
                    usage = {"input_tokens": int(getattr(u, "prompt_tokens", 0) or 0),
                             "output_tokens": int(getattr(u, "completion_tokens", 0) or 0),
                             "total_tokens": int(getattr(u, "total_tokens", 0) or 0)}
                    self.input_tokens += usage["input_tokens"]
                    self.output_tokens += usage["output_tokens"]
                    self.total_tokens += usage["total_tokens"]
                    break
                except Exception as exc:
                    last_error = exc
                    if attempt < 2:
                        time.sleep(min(2 ** attempt * 2, 8))
            else:
                raise RuntimeError(f"DeepSeek annotation failed for {patch.key}: {last_error}") from last_error
        validate_annotations(result)
        result["_cwemap_provenance"] = {
            "provider": self.backend,
            "model": self.model,
            "cache_schema": provider_schema,
            "usage": usage,
            "created_unix": int(time.time())
        }
        json_write(cache_path, result)
        return result


def validate_annotations(result: Any) -> None:
    if not isinstance(result, dict) or not isinstance(result.get("annotations"), list):
        raise ValueError("Annotation output must be an object containing an annotations array")
    if len(result["annotations"]) > 30:
        raise ValueError("Too many role annotations; maximum is 30")
    for item in result["annotations"]:
        if not isinstance(item, dict):
            raise ValueError("Each role annotation must be an object")
        if item.get("phase") not in PHASES:
            raise ValueError("Invalid annotation phase")
        if item.get("role") not in FUNCTIONAL_ROLES:
            raise ValueError("Invalid functional role")
        for field in ("entity", "evidence"):
            if not isinstance(item.get(field), str):
                raise ValueError(f"Annotation field {field} must be a string")
        if "file_name" in item and not isinstance(item.get("file_name"), str):
            raise ValueError("Annotation field file_name must be a string when supplied")


def materialize(patch: Patch, annotations: Dict[str, Any], ast_mode: str = "auto") -> nx.MultiDiGraph:
    builder = ProgramGraphBuilder(max_lines_per_phase=0, ast_mode=ast_mode)
    return builder.build(patch, annotations.get("annotations", []))


def node_text(graph: nx.MultiDiGraph, node: str) -> str:
    attr = graph.nodes[node]
    role = attr.get("functional_role", "unknown")
    role_text = "" if role == "unknown" else f" role={role}"
    action = attr.get("action", "")
    action_text = "" if not action else f" action={action}"
    return f"{attr['node_kind']}{role_text}{action_text} name={attr['name']}"


def edge_text(graph: nx.MultiDiGraph, src: str, dst: str, attr: Dict[str, Any]) -> str:
    return (f"{node_text(graph, src)} [REL] {attr['relation']} [CATEGORY] {attr['category']} "
            f"[TO] {node_text(graph, dst)}")


def prime_graph_embeddings(encoder: FrozenEncoder, graphs: List[nx.MultiDiGraph]) -> None:
    texts: List[str] = []
    for graph in graphs:
        texts.extend(node_text(graph, node) for node in graph.nodes())
        texts.extend(edge_text(graph, src, dst, attr)
                     for src, dst, _, attr in graph.edges(keys=True, data=True))
    encoder.precompute(texts)


def security_core(graph: nx.MultiDiGraph, radius: int, max_nodes: int) -> nx.MultiDiGraph:
    """Build a deterministic repair-centred core without inventing security roles."""
    if not graph.number_of_nodes():
        empty = nx.MultiDiGraph()
        empty.graph["core_mode"] = "empty_graph"
        return empty
    seed_roles = {"untrusted_input", "validation_check", "control_predicate", "security_operation"}
    role_seeds = [node for node, attr in graph.nodes(data=True)
                  if attr.get("functional_role") in seed_roles]
    phase_order = {"delta": 0, "before": 1, "after": 2}
    kind_order = {"predicate": 0, "function_call": 1, "statement": 2,
                  "identifier": 3, "operator": 4, "literal": 5, "patch_change": 6}

    def priority(node: str) -> Tuple[int, int, int, str]:
        attr = graph.nodes[node]
        role_priority = 0 if attr.get("functional_role") in seed_roles else 1
        return (role_priority, phase_order.get(attr.get("phase"), 9),
                kind_order.get(attr.get("node_kind"), 9), node)

    all_sorted = sorted(graph.nodes(), key=lambda node: (
        phase_order.get(graph.nodes[node].get("phase"), 9),
        -graph.degree(node), kind_order.get(graph.nodes[node].get("node_kind"), 9), node
    ))
    if role_seeds:
        seeds = sorted(role_seeds, key=priority)
        mode = "role_anchored"
    else:
        # Structural fallback selects visible repair/code elements but leaves
        # their functional_role=unknown; it never fabricates a security label.
        seeds = all_sorted
        mode = "structural_fallback"

    # Preserve a source-grounded anchor from each available phase. Prefer a
    # validated role seed in that phase; otherwise use its highest-degree node.
    chosen: List[str] = []
    for phase in PHASES:
        phase_role = [node for node in role_seeds if graph.nodes[node].get("phase") == phase]
        phase_nodes = [node for node in all_sorted if graph.nodes[node].get("phase") == phase]
        anchor = (sorted(phase_role, key=priority)[0] if phase_role else
                  (phase_nodes[0] if phase_nodes else None))
        if anchor is not None and len(chosen) < max_nodes and anchor not in chosen:
            chosen.append(anchor)
    # Add further role anchors; in fallback mode retain a small structural seed
    # set and let bounded neighborhood expansion supply its context.
    target_seed_count = max_nodes if role_seeds else min(max_nodes, max(3, len(chosen)))
    for node in seeds:
        if len(chosen) >= target_seed_count:
            break
        if node not in chosen:
            chosen.append(node)
    chosen = chosen[:max_nodes]

    adjacency: Dict[str, set] = collections.defaultdict(set)
    for src, dst, attr in graph.edges(data=True):
        if attr.get("category") in {"program", "change"}:
            adjacency[src].add(dst)
            adjacency[dst].add(src)
    frontier = list(chosen)
    for _ in range(radius):
        next_frontier: List[str] = []
        for node in frontier:
            for neighbor in sorted(adjacency[node]):
                if neighbor not in chosen and neighbor not in next_frontier:
                    if len(chosen) + len(next_frontier) < max_nodes:
                        next_frontier.append(neighbor)
        chosen.extend(next_frontier)
        frontier = next_frontier
        if not frontier:
            break
    core = graph.subgraph(chosen).copy()
    core.graph["core_mode"] = mode
    core.graph["role_seed_count"] = len(role_seeds)
    core.graph["represented_phases"] = sorted({core.nodes[n]["phase"] for n in core.nodes()})
    return core


def necessary_compatibility(core: nx.MultiDiGraph, reference: nx.MultiDiGraph) -> Tuple[bool, str]:
    """Safe necessary conditions only; never compare core counts to whole-graph signatures."""
    for phase in PHASES:
        q_count = sum(1 for _, attr in core.nodes(data=True) if attr.get("phase") == phase)
        r_count = sum(1 for _, attr in reference.nodes(data=True) if attr.get("phase") == phase)
        if q_count > r_count:
            return False, f"insufficient_nodes:{phase}:{q_count}>{r_count}"
    q_edges = collections.Counter()
    r_edges = collections.Counter()
    for _, _, attr in core.edges(data=True):
        if attr.get("category") in {"program", "change", "identity"}:
            q_edges[(attr["category"], attr["relation"], attr["src_phase"], attr["dst_phase"])] += 1
    for _, _, attr in reference.edges(data=True):
        if attr.get("category") in {"program", "change", "identity"}:
            r_edges[(attr["category"], attr["relation"], attr["src_phase"], attr["dst_phase"])] += 1
    for signature, count in q_edges.items():
        if count > r_edges[signature]:
            return False, f"insufficient_edges:{signature}:{count}>{r_edges[signature]}"
    return True, "necessary_conditions_passed"


def roles_compatible(left: str, right: str) -> bool:
    if left == "unknown" or right == "unknown":
        return True
    return right in ROLE_COMPATIBILITY.get(left, {left})


def node_compatible(q_attr: Dict[str, Any], r_attr: Dict[str, Any]) -> bool:
    """TCPEA node compatibility uses phase, program kind, and validated roles only.

    Semantic embedding similarity is deliberately excluded here; it belongs to
    NERP after structural mappings have been established.
    """
    if q_attr.get("phase") != r_attr.get("phase"):
        return False
    # DELTA removed-code nodes cannot correspond to added-code nodes merely
    # because their lexical node_kind and surrounding relation labels coincide.
    if q_attr.get("phase") == "delta" and q_attr.get("action", "") != r_attr.get("action", ""):
        return False
    q_kind, r_kind = q_attr.get("node_kind"), r_attr.get("node_kind")
    q_role = q_attr.get("functional_role", "unknown")
    r_role = r_attr.get("functional_role", "unknown")
    if not roles_compatible(q_role, r_role):
        return False
    if q_kind == r_kind:
        return True
    return (q_role != "unknown" and r_role != "unknown"
            and roles_compatible(q_role, r_role))


def compatible_edges(query_attr: Dict[str, Any], reference_attr: Dict[str, Any]) -> bool:
    # Program relation labels are predefined and canonical: structural matching
    # requires exact category, relation, direction, and endpoint correspondence.
    return (query_attr.get("category") == reference_attr.get("category")
            and query_attr.get("relation") == reference_attr.get("relation"))


def parallel_match(query: nx.MultiDiGraph, reference: nx.MultiDiGraph,
                   qu: str, qv: str, ru: str, rv: str
                   ) -> Optional[Dict[Tuple[str, str, str], Tuple[str, str, str]]]:
    query_edges = list(query.get_edge_data(qu, qv, default={}).items())
    if not query_edges:
        return {}
    reference_edges = list(reference.get_edge_data(ru, rv, default={}).items())
    if len(query_edges) > len(reference_edges):
        return None
    possible = [
        [j for j, (_, ref_attr) in enumerate(reference_edges)
         if compatible_edges(query_attr, ref_attr)]
        for _, query_attr in query_edges
    ]
    if any(not candidates for candidates in possible):
        return None
    used: Dict[int, int] = {}

    def augment(index: int, visited: set) -> bool:
        for candidate in possible[index]:
            if candidate in visited:
                continue
            visited.add(candidate)
            if candidate not in used or augment(used[candidate], visited):
                used[candidate] = index
                return True
        return False

    if not all(augment(index, set()) for index in range(len(query_edges))):
        return None
    return {
        (qu, qv, str(query_edges[index][0])): (ru, rv, str(reference_edges[j][0]))
        for j, index in used.items()
    }


def bounded_vf2(core: nx.MultiDiGraph, reference: nx.MultiDiGraph,
                budget: int, max_mappings: int) -> Tuple[List[Tuple[dict, dict]], str, int]:
    """Bounded complete non-induced matching; no embedding score is used by TCPEA."""
    if core.number_of_edges() == 0:
        return [], "NO_STRUCTURAL_EDGES", 0
    candidates: Dict[str, List[str]] = {}
    for query_node, query_attr in core.nodes(data=True):
        possible: List[Tuple[int, int, str]] = []
        for ref_node, ref_attr in reference.nodes(data=True):
            if core.in_degree(query_node) > reference.in_degree(ref_node):
                continue
            if core.out_degree(query_node) > reference.out_degree(ref_node):
                continue
            if not node_compatible(query_attr, ref_attr):
                continue
            q_role = query_attr.get("functional_role", "unknown")
            r_role = ref_attr.get("functional_role", "unknown")
            role_penalty = 0 if q_role != "unknown" and q_role == r_role else 1
            kind_penalty = 0 if query_attr.get("node_kind") == ref_attr.get("node_kind") else 1
            possible.append((role_penalty, kind_penalty, ref_node))
        if not possible:
            return [], "NO_CANDIDATE", 0
        candidates[query_node] = [node for _, _, node in sorted(possible)]

    order = sorted(core.nodes(), key=lambda node: (len(candidates[node]), -core.degree(node), node))
    assignment: Dict[str, str] = {}
    occupied: set = set()
    results: List[Tuple[dict, dict]] = []
    attempts = 0
    status = "NO_MATCH_EXHAUSTIVE"

    def backtrack(depth: int) -> None:
        nonlocal attempts, status
        if status in {"BUDGET_EXHAUSTED", "MAPPING_LIMIT"}:
            return
        if depth == len(order):
            mapped_edges: Dict[Tuple[str, str, str], Tuple[str, str, str]] = {}
            for query_src in core.nodes():
                for query_dst in core.successors(query_src):
                    edge_map = parallel_match(core, reference, query_src, query_dst,
                                               assignment[query_src], assignment[query_dst])
                    if edge_map is None:
                        return
                    mapped_edges.update(edge_map)
            if len(mapped_edges) != core.number_of_edges():
                return
            results.append((dict(assignment), mapped_edges))
            status = "MATCH_EXHAUSTIVE"
            if len(results) >= max_mappings:
                status = "MAPPING_LIMIT"
            return

        query_node = order[depth]
        for ref_node in candidates[query_node]:
            if status in {"BUDGET_EXHAUSTED", "MAPPING_LIMIT"}:
                return
            if attempts >= budget:
                status = "BUDGET_EXHAUSTED"
                return
            attempts += 1
            if ref_node in occupied:
                continue
            valid = True
            for assigned_query, assigned_ref in assignment.items():
                for q_src, q_dst, r_src, r_dst in (
                    (query_node, assigned_query, ref_node, assigned_ref),
                    (assigned_query, query_node, assigned_ref, ref_node),
                ):
                    if parallel_match(core, reference, q_src, q_dst, r_src, r_dst) is None:
                        valid = False
                        break
                if not valid:
                    break
            if valid and parallel_match(core, reference, query_node, query_node,
                                        ref_node, ref_node) is not None:
                assignment[query_node] = ref_node
                occupied.add(ref_node)
                backtrack(depth + 1)
                occupied.remove(ref_node)
                del assignment[query_node]

    backtrack(0)
    if results and status == "NO_MATCH_EXHAUSTIVE":
        status = "MATCH_EXHAUSTIVE"
    return results, status, attempts


def _margin_to_unit_score(positive: float, negatives: Sequence[float],
                          temperature: float = 0.10) -> Tuple[float, float]:
    """Convert a matched-pair cosine margin over hard negatives to [0, 1].

    A missing comparison set is neutral (0.5), not perfect confidence. The
    logistic transform avoids treating globally high CodeBERT cosine values as
    discriminative evidence when unrelated code fragments are also similar.
    """
    if not negatives:
        return 0.5, 0.0
    margin = float(positive) - max(float(value) for value in negatives)
    z = float(np.clip(margin / max(temperature, 1e-6), -30.0, 30.0))
    return float(1.0 / (1.0 + math.exp(-z))), margin


def score_mapping_v433(core: nx.MultiDiGraph, reference: nx.MultiDiGraph,
                       node_map: dict, edge_map: dict,
                       encoder: FrozenEncoder) -> Dict[str, float]:
    """V4.3.3 raw-cosine scoring retained for controlled ablation only."""
    node_similarities = [encoder.similarity(node_text(core, q), node_text(reference, r))
                         for q, r in node_map.items()]
    edge_similarities = [encoder.similarity(
        edge_text(core, q_src, q_dst, core[q_src][q_dst][q_key]),
        edge_text(reference, r_src, r_dst, reference[r_src][r_dst][r_key]))
        for (q_src, q_dst, q_key), (r_src, r_dst, r_key) in edge_map.items()]
    node_score = float(np.mean([(x + 1.0) / 2.0 for x in node_similarities])) if node_similarities else 0.0
    edge_score = float(np.mean([(x + 1.0) / 2.0 for x in edge_similarities])) if edge_similarities else 0.0
    edge_coverage = len(edge_map) / max(1, core.number_of_edges())
    phases = {a["phase"] for _, a in core.nodes(data=True)}
    mapped = {core.nodes[q]["phase"] for q in node_map}
    phase_coverage = len(mapped & phases) / max(1, len(phases))
    role_pairs = [(core.nodes[q].get("functional_role", "unknown"),
                   reference.nodes[r].get("functional_role", "unknown"))
                  for q, r in node_map.items()
                  if core.nodes[q].get("functional_role", "unknown") != "unknown"
                  and reference.nodes[r].get("functional_role", "unknown") != "unknown"]
    role_agreement = (sum(roles_compatible(a, b) for a, b in role_pairs) / len(role_pairs)) if role_pairs else 0.0
    nerp = 0.5 * node_score + 0.5 * edge_score
    return {"node_score": node_score, "edge_score": edge_score,
            "node_margin_score": 0.5, "edge_margin_score": 0.5,
            "node_margin": 0.0, "edge_margin": 0.0,
            "edge_coverage": float(edge_coverage), "phase_coverage": float(phase_coverage),
            "role_agreement": float(role_agreement), "role_pair_count": len(role_pairs),
            "nerp_score": float(nerp), "relevance": float(nerp * edge_coverage * phase_coverage),
            "nerp_scoring_version": "v4.3.3_raw_cosine"}


def score_mapping(core: nx.MultiDiGraph, reference: nx.MultiDiGraph,
                  node_map: dict, edge_map: dict, encoder: FrozenEncoder,
                  temperature: float = 0.10) -> Dict[str, float]:
    """V4.4 NERP: mapped-pair semantics contrasted against local hard negatives.

    TCPEA supplies the injective, phase- and relation-consistent correspondences.
    NERP then measures whether each mapped pair is more semantically compatible
    than other structurally eligible nodes/edges in the same reference graph.
    No CWE label, candidate path, or taxonomy information is accessed here.
    """
    node_raw, node_margin_scores, node_margins = [], [], []
    mapped_reference_nodes = set(node_map.values())
    for q, r in node_map.items():
        q_text = node_text(core, q)
        positive = encoder.similarity(q_text, node_text(reference, r))
        node_raw.append(positive)
        negatives = []
        q_attr = core.nodes[q]
        for candidate, r_attr in reference.nodes(data=True):
            # Nodes already assigned to another query node are not valid
            # alternatives under this injective mapping; compare only against
            # structurally eligible, currently unassigned reference nodes.
            if candidate in mapped_reference_nodes or not node_compatible(q_attr, r_attr):
                continue
            negatives.append(encoder.similarity(q_text, node_text(reference, candidate)))
        margin_score, margin = _margin_to_unit_score(positive, negatives, temperature)
        node_margin_scores.append(margin_score)
        if negatives:
            node_margins.append(margin)

    edge_raw, edge_margin_scores, edge_margins = [], [], []
    mapped_reference_edges = {(u, v, str(key)) for (u, v, key) in edge_map.values()}
    for (q_src, q_dst, q_key), (r_src, r_dst, r_key) in edge_map.items():
        q_attr = core[q_src][q_dst][q_key]
        q_text = edge_text(core, q_src, q_dst, q_attr)
        positive = encoder.similarity(q_text, edge_text(
            reference, r_src, r_dst, reference[r_src][r_dst][r_key]))
        edge_raw.append(positive)
        negatives = []
        signature = (q_attr.get("category"), q_attr.get("relation"),
                    q_attr.get("src_phase"), q_attr.get("dst_phase"))
        for u, v, key, attr in reference.edges(keys=True, data=True):
            # Edges already assigned to any query edge are occupied by the
            # current injective edge correspondence and cannot be negatives.
            if (u, v, str(key)) in mapped_reference_edges:
                continue
            other = (attr.get("category"), attr.get("relation"),
                     attr.get("src_phase"), attr.get("dst_phase"))
            if other == signature:
                negatives.append(encoder.similarity(q_text, edge_text(reference, u, v, attr)))
        margin_score, margin = _margin_to_unit_score(positive, negatives, temperature)
        edge_margin_scores.append(margin_score)
        if negatives:
            edge_margins.append(margin)

    node_score = float(np.mean([(x + 1.0) / 2.0 for x in node_raw])) if node_raw else 0.5
    edge_score = float(np.mean([(x + 1.0) / 2.0 for x in edge_raw])) if edge_raw else 0.5
    node_contrast = float(np.mean(node_margin_scores)) if node_margin_scores else 0.5
    edge_contrast = float(np.mean(edge_margin_scores)) if edge_margin_scores else 0.5
    edge_coverage = len(edge_map) / max(1, core.number_of_edges())
    query_phases = {attr["phase"] for _, attr in core.nodes(data=True)}
    mapped_phases = {core.nodes[q]["phase"] for q in node_map}
    phase_coverage = len(mapped_phases & query_phases) / max(1, len(query_phases))
    known_role_pairs = [
        (core.nodes[q].get("functional_role", "unknown"),
         reference.nodes[r].get("functional_role", "unknown"))
        for q, r in node_map.items()
        if core.nodes[q].get("functional_role", "unknown") != "unknown"
        and reference.nodes[r].get("functional_role", "unknown") != "unknown"]
    role_agreement = (sum(1 for left, right in known_role_pairs if roles_compatible(left, right))
                      / len(known_role_pairs)) if known_role_pairs else 0.5

    # Contrastive margins carry most of the ranking signal. Raw cosine is kept
    # as a low-weight semantic floor; role agreement is deliberately modest
    # because role annotations can be incomplete or uncertain.
    nerp = (0.35 * node_contrast + 0.40 * edge_contrast
           + 0.05 * role_agreement + 0.10 * node_score + 0.10 * edge_score)
    relevance = nerp * edge_coverage * phase_coverage
    return {
        "node_score": float(node_score), "edge_score": float(edge_score),
        "node_margin_score": node_contrast, "edge_margin_score": edge_contrast,
        "node_margin": float(np.mean(node_margins)) if node_margins else 0.0,
        "edge_margin": float(np.mean(edge_margins)) if edge_margins else 0.0,
        "edge_coverage": float(edge_coverage), "phase_coverage": float(phase_coverage),
        "role_agreement": float(role_agreement), "role_pair_count": len(known_role_pairs),
        "nerp_score": float(nerp), "relevance": float(relevance),
        "nerp_scoring_version": "v4.4_local_contrastive"}


def tcpea_align(core: nx.MultiDiGraph, reference: nx.MultiDiGraph,
                budget: int, max_mappings: int) -> Tuple[List[Tuple[dict, dict]], str, int, str]:
    """TCPEA: phase-consistent structural matching, without CWE metadata or embeddings."""
    compatible, reason = necessary_compatibility(core, reference)
    if not compatible:
        return [], "NECESSARY_CONDITION_REJECTED", 0, reason
    mappings, status, attempts = bounded_vf2(core, reference, budget, max_mappings)
    return mappings, status, attempts, reason


def nerp_rank(core: nx.MultiDiGraph, reference: nx.MultiDiGraph,
              mappings: List[Tuple[dict, dict]], encoder: FrozenEncoder) -> Optional[dict]:
    """NERP: rank valid TCPEA mappings using node and edge semantic relevance."""
    if not mappings:
        return None
    scored = []
    for node_map, edge_map in mappings:
        components = score_mapping(core, reference, node_map, edge_map, encoder)
        scored.append((components["nerp_score"], json.dumps(node_map, sort_keys=True),
                       components, node_map, edge_map))
    _, _, components, node_map, edge_map = max(scored, key=lambda item: (item[0], item[1]))
    phases = sorted({core.nodes[node]["phase"] for node in node_map})
    available_phases = sorted({attr["phase"] for _, attr in core.nodes(data=True)})
    return {
        **components,
        "phases": phases,
        "available_phases": available_phases,
        "mapping": node_map,
        "edge_mapping": [
            {"query": [q_src, q_dst, q_key], "reference": [r_src, r_dst, r_key]}
            for (q_src, q_dst, q_key), (r_src, r_dst, r_key) in edge_map.items()
        ],
        "edge_mapping_count": len(edge_map),
        "node_mapping_count": len(node_map),
        "align_quality": float(components["edge_score"] * components["edge_coverage"]),
    }


def security_evidence_units(graph: nx.MultiDiGraph, max_cores: int = 12,
                            fragment_nodes: int = 5, radius: int = 1,
                            max_nodes: int = 12,
                            anchor_policy: str = "structural") -> List[nx.MultiDiGraph]:
    """Bounded *connected* target evidence units, not an arbitrary 12-node union.

    A unit consists only of observed, deterministic program/identity/change edges;
    it must contain at least one relation other than `contains`/`same_symbol`.
    No CWE label or reference graph is inspected when selecting target units.
    Each unit is matched in its entirety, non-induced and injectively, by TCPEA.
    Separate unit mappings are NEVER concatenated into an unverified global mapping.
    """
    if anchor_policy not in {"structural", "role_aware"}:
        raise ValueError("anchor_policy must be structural or role_aware")
    if graph.number_of_nodes() < 2:
        return []
    meaningful = {"calls", "argument_to", "guards", "reads", "writes",
                  "evaluates", "compares", "returns", "adds", "removes"}
    edge_priority = {"guards": 0, "argument_to": 1, "compares": 2,
                     "evaluates": 3, "calls": 4, "writes": 5,
                     "reads": 6, "returns": 7, "adds": 8, "removes": 9,
                     "same_symbol": 10, "contains": 11}
    adj = collections.defaultdict(list)
    for u, v, attr in graph.edges(data=True):
        if attr.get("category") not in {"program", "change", "identity"}:
            continue
        relation = attr.get("relation", "")
        adj[u].append((v, relation))
        adj[v].append((u, relation))

    role_names = {"validation_check", "control_predicate", "untrusted_input", "security_operation"}
    phase_rank = {"delta": 0, "after": 1, "before": 2}
    kind_rank = {"predicate": 0, "function_call": 1, "identifier": 2,
                 "statement": 3, "patch_change": 4, "operator": 5, "literal": 6}

    def anchor_rank(node):
        a = graph.nodes[node]
        role = (anchor_policy == "role_aware" and
                a.get("functional_role", "unknown") in role_names)
        codekind = a.get("node_kind") in {"predicate", "function_call", "identifier", "statement"}
        return (0 if role else 1, 0 if codekind else 1,
                phase_rank.get(a.get("phase"), 5), kind_rank.get(a.get("node_kind"), 7),
                -len(adj[node]), node)

    anchor_nodes = sorted((n for n in graph if adj[n]), key=anchor_rank)
    hard_size = max(2, min(max_nodes, fragment_nodes))
    trial_sizes = sorted({min(3, hard_size), hard_size})
    candidates: Dict[frozenset, Tuple[float, nx.MultiDiGraph]] = {}
    for anchor in anchor_nodes[:min(100, len(anchor_nodes))]:
        # Restrict every candidate to a true graph-radius neighborhood.
        allowed = {anchor}
        frontier = {anchor}
        for _ in range(max(0, radius)):
            following = {v for u in frontier for v, _ in adj[u]} - allowed
            allowed.update(following)
            frontier = following
            if not frontier:
                break
        for target_size in trial_sizes:
            selected = [anchor]
            frontier = [anchor]
            # expansion is undirected for core selection, but ALL original
            # directed edges are preserved by the induced target subgraph.
            for _ in range(target_size):
                if len(selected) >= target_size or not frontier:
                    break
                choices = []
                for u in selected:
                    for v, rel in adj[u]:
                        if v in selected or v not in allowed:
                            continue
                        a = graph.nodes[v]
                        same_phase = a.get("phase") == graph.nodes[anchor].get("phase")
                        has_role = (anchor_policy == "role_aware" and
                                    a.get("functional_role", "unknown") in role_names)
                        choices.append((edge_priority.get(rel, 12),
                                        0 if same_phase else 1,
                                        0 if has_role else 1,
                                        kind_rank.get(a.get("node_kind"), 7), v))
                if not choices:
                    break
                chosen = sorted(choices)[0][-1]
                selected.append(chosen)
                frontier = [chosen]
            if len(selected) < 2:
                continue
            unit = graph.subgraph(selected).copy()
            relationships = [attr.get("relation") for _, _, attr in unit.edges(data=True)]
            substantial = sum(r in meaningful for r in relationships)
            # A single non-generic, observed relation is a valid minimal
            # structural unit. Requiring two edges discarded small but meaningful
            # diffs (e.g., one guard/call/read/write relation) before TCPEA could test them.
            if substantial < 1 or not relationships:
                continue
            # Reject purely generic edge motifs (e.g. one statement contains a variable).
            phase_names = {a["phase"] for _, a in unit.nodes(data=True)}
            known_roles = sum(a.get("functional_role", "unknown") in role_names
                              for _, a in unit.nodes(data=True))
            role_bonus = 2.0 * int(known_roles > 0) if anchor_policy == "role_aware" else 0.0
            score = (role_bonus + 0.45 * min(5, substantial)
                     + 0.10 * min(6, len(relationships)) + 0.12 * len(phase_names)
                     - 0.03 * len(selected))
            unit.graph.update({"core_mode": ("role_anchored" if anchor_policy == "role_aware" and known_roles
                                              else "structural_only"),
                               "anchor_policy": anchor_policy,
                               "role_seed_count": known_roles,
                               "represented_phases": sorted(phase_names),
                               "target_anchor": anchor,
                               "meaningful_edges": substantial})
            key = frozenset(selected)
            if key not in candidates or score > candidates[key][0]:
                candidates[key] = (score, unit)

    # Diversify across BEFORE, DELTA, AFTER without requiring an unsupported
    # three-phase *connected* motif to exist in a diff-only graph.
    pools = {p: [] for p in PHASES}
    for score, unit in candidates.values():
        phase = graph.nodes[unit.graph["target_anchor"]]["phase"]
        pools[phase].append((score, unit))
    for phase in PHASES:
        pools[phase].sort(key=lambda item: (-item[0], -item[1].number_of_edges(),
                                            str(item[1].graph["target_anchor"])))
    selected_units = []
    seen = set()
    order = ("delta", "after", "before")
    while len(selected_units) < max_cores and any(pools[p] for p in PHASES):
        for phase in order:
            if not pools[phase] or len(selected_units) >= max_cores:
                continue
            score, unit = pools[phase].pop(0)
            key = frozenset(unit.nodes())
            if key in seen:
                continue
            seen.add(key)
            selected_units.append(unit)
    return selected_units


def align_target(patch: Patch, retrieved: List[Tuple[Patch, float]], extractor: Extractor,
                 encoder: FrozenEncoder, budget: int,
                 max_nodes: int, radius: int, max_mappings: int,
                 graph_dir: Optional[Path] = None,
                 max_cores: int = 12, fragment_nodes: int = 5,
                 ) -> Tuple[List[dict], List[dict], dict]:
    target_graph = materialize(patch, extractor.extract(patch))
    cores = security_evidence_units(target_graph, max_cores=max_cores,
                                   fragment_nodes=fragment_nodes,
                                   radius=radius, max_nodes=max_nodes)
    if graph_dir is not None:
        graph_dir.mkdir(parents=True, exist_ok=True)
        json_write(graph_dir / f"{sha(patch.key)}_target_graph.json", graph_to_json(target_graph))
        for i, core in enumerate(cores):
            json_write(graph_dir / f"{sha(patch.key)}_unit_{i:02d}.json", graph_to_json(core))
    phase_available = sorted({a["phase"] for _, a in target_graph.nodes(data=True)
                              if a["node_kind"] != "patch_change"})
    target_diag = {"target_nodes": target_graph.number_of_nodes(),
                   "target_edges": target_graph.number_of_edges(),
                   "core_nodes": max((u.number_of_nodes() for u in cores), default=0),
                   "core_edges": max((u.number_of_edges() for u in cores), default=0),
                   "core_mode": ("multi_evidence_units" if cores else "no_valid_unit"),
                   "role_seed_count": sum(any(a.get("functional_role", "unknown") != "unknown"
                                              for _, a in unit.nodes(data=True)) for unit in cores),
                   "core_phases": sorted({a["phase"] for unit in cores for _, a in unit.nodes(data=True)}),
                   "available_phases": phase_available,
                   "evidence_units": len(cores),
                   "unit_sizes": [{"nodes": u.number_of_nodes(), "edges": u.number_of_edges(),
                                   "phases": u.graph.get("represented_phases", []),
                                   "mode": u.graph.get("core_mode")}
                                  for u in cores]}
    if not cores:
        return [], [{"status": "NO_GROUNDED_EVIDENCE_UNIT", "reference": None}], target_diag

    reference_graphs = []
    for reference_patch, pvr_score in retrieved:
        graph = materialize(reference_patch, extractor.extract(reference_patch))
        reference_graphs.append((reference_patch, pvr_score, graph))
        if graph_dir is not None:
            json_write(graph_dir / f"{sha(reference_patch.key)}_reference_graph.json", graph_to_json(graph))
    prime_graph_embeddings(encoder, list(cores) + [item[2] for item in reference_graphs])

    evidence, logs = [], []
    for reference_patch, pvr_score, reference in reference_graphs:
        best = None
        total_attempts = 0
        status_counts = collections.Counter()
        accepted_units = 0
        for unit_idx, core in enumerate(cores):
            left = budget - total_attempts
            if left <= 0:
                status_counts["BUDGET_EXHAUSTED"] += 1
                break
            # The total VF2 candidate budget per reference is shared by all units.
            core_budget = min(left, max(100, budget // max(1, len(cores))))
            mappings, status, attempts, reason = tcpea_align(core, reference,
                                                             core_budget, max_mappings)
            status_counts[status] += 1
            total_attempts += attempts
            if not mappings:
                continue
            accepted_units += 1
            ranked = nerp_rank(core, reference, mappings, encoder)
            if ranked is None:
                continue
            known_role_pairs = sum(1 for q, r in ranked["mapping"].items()
                                   if core.nodes[q].get("functional_role", "unknown") != "unknown"
                                   and reference.nodes[r].get("functional_role", "unknown") != "unknown")
            meaningful_edges = core.graph.get("meaningful_edges", 0)
            # Strength is an explicit bounded evidence-quality heuristic, not a
            # prediction probability. NERP node/edge cosines remain separately saved.
            specificity = (0.6 + 0.4 * min(1.0, meaningful_edges / 4))
            role_quality = (0.85 if not known_role_pairs else 1.0)
            phase_fraction = len(ranked["phases"]) / max(1, len(phase_available))
            ranked.update({"available_phases": phase_available,
                           "phase_coverage": phase_fraction,
                           "meaningful_edges": meaningful_edges,
                           "matched_roles": known_role_pairs,
                           "fragment_index": unit_idx,
                           "fragment_nodes": core.number_of_nodes(),
                           "fragment_edges": core.number_of_edges(),
                           "core_mode": core.graph.get("core_mode"),
                           "relevance": float(ranked["nerp_score"] * specificity * role_quality),
                           "align_quality": float(ranked["edge_score"] * specificity),
                           "search_status": status,
                           "fragment_quality_note": "unit-local complete mapping, not global graph match"})
            if best is None or (ranked["relevance"], ranked["fragment_edges"],
                                -ranked["fragment_index"]) > (best["relevance"],
                                                               best["fragment_edges"],
                                                               -best["fragment_index"]):
                best = ranked
        most_common = status_counts.most_common(1)[0][0] if status_counts else "NO_UNITS_SEARCHED"
        log = {"reference": reference_patch.key,
               "status": "UNIT_MATCH" if best is not None else most_common,
               "attempts": total_attempts,
               "accepted_mappings": accepted_units,
               "units_evaluated": sum(status_counts.values()),
               "unit_statuses": dict(status_counts),
               "budget": budget}
        logs.append(log)
        if best is not None:
            evidence.append({"reference": reference_patch.key,
                             "pvr_score": float(pvr_score), **best})
    evidence.sort(key=lambda item: (-item["relevance"], -item["pvr_score"], item["reference"]))
    for rank, item in enumerate(evidence, 1):
        item["nerp_rank"] = rank
    return evidence, logs, target_diag


# class Taxonomy:
#     """Frozen external CWE hierarchy, or explicitly marked train-path proxy."""
#     def __init__(self, train: List[Patch], taxonomy_json: Optional[Path] = None,
#                  taxonomy_csv: Optional[Path] = None):
#         self.paths = {tuple(patch.label) for patch in train if patch.label}
#         if taxonomy_json is None and taxonomy_csv is None:
#             children: Dict[str, set] = collections.defaultdict(set)
#             for path in self.paths:
#                 parent = ROOT
#                 for child in path:
#                     children[parent].add(child)
#                     parent = child
#             self.source = "training_path_proxy"
#             self.children = {parent: sorted(values) for parent, values in children.items()}
#             return

#         if taxonomy_csv is not None:
#             if not taxonomy_csv.is_file():
#                 raise FileNotFoundError(f"Frozen CWE taxonomy CSV not found: {taxonomy_csv}")
#             rows = []
#             with taxonomy_csv.open("r", encoding="utf-8-sig", newline="") as handle:
#                 reader = csv.DictReader(handle)
#                 required = {"CWE-ID", "Related Weaknesses"}
#                 if not required.issubset(set(reader.fieldnames or [])):
#                     raise ValueError(f"Taxonomy CSV must contain columns {sorted(required)}")
#                 for row in reader:
#                     raw_id = str(row.get("CWE-ID", "")).strip()
#                     if raw_id.isdigit():
#                         rows.append((f"CWE-{raw_id}", str(row.get("Related Weaknesses") or "")))
#             ids = {cwe for cwe, _ in rows}
#             external: Dict[str, set] = collections.defaultdict(set)
#             parent_map: Dict[str, set] = collections.defaultdict(set)
#             for child, relations in rows:
#                 for match in re.finditer(
#                     r"NATURE:ChildOf:CWE ID:(\d+):VIEW ID:1000(?::|\b)", relations
#                 ):
#                     parent = f"CWE-{match.group(1)}"
#                     if parent in ids:
#                         external[parent].add(child)
#                         parent_map[child].add(parent)
#             roots = sorted(ids - set(parent_map))
#             if not roots:
#                 raise ValueError("CSV taxonomy has no root CWE nodes for VIEW ID 1000")
#             external[ROOT].update(roots)
#             # Include all nodes, including leaves, so terminal detection is explicit.
#             for cwe in ids:
#                 external.setdefault(cwe, set())
#             for path in self.paths:
#                 for parent, child in zip((ROOT,) + path[:-1], path):
#                     if child not in external.get(parent, set()):
#                         raise ValueError(
#                             f"Training path {path} is incompatible with CSV taxonomy edge {parent}->{child}"
#                         )
#             self._check_acyclic(external)
#             self.source = "external_frozen_taxonomy_csv_view_1000_plus_training_option_b"
#             self.children = {parent: sorted(values) for parent, values in external.items()}
#             self.csv_node_count = len(ids)
#             self.csv_root_count = len(roots)
#             self.csv_edge_count = sum(len(values) for values in external.values())
#             return

#         document = json.loads(taxonomy_json.read_text(encoding="utf-8"))
#         raw = document.get("children", document) if isinstance(document, dict) else None
#         if not isinstance(raw, dict) or ROOT not in raw:
#             raise ValueError("--taxonomy-json must map __ROOT__ and CWE nodes to child arrays")
#         external: Dict[str, set] = collections.defaultdict(set)
#         for parent, children in raw.items():
#             if not isinstance(parent, str) or (parent != ROOT and not re.fullmatch(r"CWE-\d+", parent)):
#                 raise ValueError(f"Invalid taxonomy parent {parent}")
#             if not isinstance(children, list):
#                 raise ValueError(f"Taxonomy children of {parent} must be a list")
#             for child in children:
#                 if not isinstance(child, str) or not re.fullmatch(r"CWE-\d+", child):
#                     raise ValueError(f"Invalid taxonomy child {child}")
#                 external[parent].add(child)
#         for path in self.paths:
#             for parent, child in zip((ROOT,) + path[:-1], path):
#                 if child not in external.get(parent, set()):
#                     raise ValueError(f"Training path {path} is incompatible with taxonomy edge {parent}->{child}")
#         self._check_acyclic(external)
#         self.source = "external_taxonomy_plus_training_option_b"
#         self.children = {parent: sorted(values) for parent, values in external.items()}

#     @staticmethod
#     def _check_acyclic(children: Dict[str, set]) -> None:
#         visiting, visited = set(), set()
#         def visit(node: str) -> None:
#             if node in visiting:
#                 raise ValueError(f"Cycle detected in supplied CWE taxonomy at {node}")
#             if node in visited:
#                 return
#             visiting.add(node)
#             for child in children.get(node, set()):
#                 visit(child)
#             visiting.remove(node)
#             visited.add(node)
#         visit(ROOT)
#         for parent in list(children):
#             visit(parent)

class Taxonomy:
    """Frozen external CWE hierarchy, or explicitly marked train-path proxy."""

    def __init__(
        self,
        train: List[Patch],
        taxonomy_json: Optional[Path] = None,
        taxonomy_csv: Optional[Path] = None
    ):
        self.paths = {
            tuple(patch.label)
            for patch in train
            if patch.label
        }

        # --------------------------------------------------
        # 1. TRAINING-PATH PROXY
        # --------------------------------------------------
        if taxonomy_json is None and taxonomy_csv is None:
            children: Dict[str, set] = collections.defaultdict(set)

            for path in self.paths:
                parent = ROOT

                for child in path:
                    children[parent].add(child)
                    parent = child

            self.source = "training_path_proxy"
            self.children = {
                parent: sorted(values)
                for parent, values in children.items()
            }

            self.training_path_audit = {
                "total_unique_training_paths": len(self.paths),
                "compatible_unique_paths": len(self.paths),
                "incompatible_unique_paths": 0,
                "incompatible_examples": []
            }

            return

        # --------------------------------------------------
        # 2. EXTERNAL MITRE CSV TAXONOMY
        # --------------------------------------------------
        if taxonomy_csv is not None:

            if not taxonomy_csv.is_file():
                raise FileNotFoundError(
                    f"Frozen CWE taxonomy CSV not found: {taxonomy_csv}"
                )

            rows = []

            with taxonomy_csv.open(
                "r",
                encoding="utf-8-sig",
                newline=""
            ) as handle:

                reader = csv.DictReader(handle)

                required = {
                    "CWE-ID",
                    "Related Weaknesses"
                }

                if not required.issubset(
                    set(reader.fieldnames or [])
                ):
                    raise ValueError(
                        f"Taxonomy CSV must contain columns {sorted(required)}"
                    )

                for row in reader:

                    raw_id = str(
                        row.get("CWE-ID", "")
                    ).strip()

                    if raw_id.isdigit():
                        rows.append((
                            f"CWE-{raw_id}",
                            str(
                                row.get("Related Weaknesses") or ""
                            )
                        ))

            # ----------------------------------------------
            # 2.1 Validate unique CWE identifiers
            # ----------------------------------------------
            ids = [cwe for cwe, _ in rows]

            if len(ids) != len(set(ids)):
                raise ValueError(
                    "Duplicate CWE identifiers found in taxonomy CSV"
                )

            ids = set(ids)

            # ----------------------------------------------
            # 2.2 Build View 1000 hierarchy
            # ----------------------------------------------
            external: Dict[str, set] = collections.defaultdict(set)
            parent_map: Dict[str, set] = collections.defaultdict(set)

            for child, relations in rows:

                for match in re.finditer(
                    r"NATURE:ChildOf:CWE ID:(\d+):VIEW ID:1000(?::|\b)",
                    relations
                ):

                    parent = f"CWE-{match.group(1)}"

                    if parent in ids:

                        external[parent].add(child)
                        parent_map[child].add(parent)

            # ----------------------------------------------
            # 2.3 Derive actual View 1000 roots
            # ----------------------------------------------
            roots = sorted(
                ids - set(parent_map)
            )

            if not roots:
                raise ValueError(
                    "CSV taxonomy has no root CWE nodes for VIEW ID 1000"
                )

            external[ROOT].update(roots)

            # Include all official nodes, including leaves.
            for cwe in ids:
                external.setdefault(cwe, set())

            pre_missing = [
                {"path": list(path), "parent": parent, "child": child}
                for path in sorted(self.paths)
                for parent, child in zip((ROOT,) + path[:-1], path)
                if child not in external.get(parent, set())
            ]
            official_edges = [
                {"parent": parent, "child": child, "provenance": "mitre_view_1000"}
                for parent, values in external.items() for child in values
            ]
            augmented_edges, augmented_nodes = self._augment_with_training_paths(
                external, self.paths, ids
            )
            self.official_edges = official_edges
            self.augmented_edges = augmented_edges
            self.augmented_nodes = augmented_nodes
            self.official_edge_count = len(official_edges)
            self.training_augmented_edge_count = len(augmented_edges)
            self.training_augmented_node_count = len(augmented_nodes)

            # ----------------------------------------------
            # 2.4 Audit training paths against augmented taxonomy
            # ----------------------------------------------
            compatible_paths = []
            incompatible_paths = []

            for path in sorted(self.paths):

                failures = []

                for parent, child in zip(
                    (ROOT,) + path[:-1],
                    path
                ):

                    if child not in external.get(parent, set()):

                        if child not in ids:
                            reason = "CHILD_MISSING_FROM_TAXONOMY"

                        elif parent != ROOT and parent not in ids:
                            reason = "PARENT_MISSING_FROM_TAXONOMY"

                        else:
                            reason = "EDGE_MISSING_FROM_VIEW_1000"

                        failures.append({
                            "parent": parent,
                            "child": child,
                            "reason": reason
                        })

                if failures:

                    incompatible_paths.append({
                        "path": list(path),
                        "failures": failures
                    })

                else:
                    compatible_paths.append(list(path))

            self.training_path_audit = {
                "total_unique_training_paths": len(self.paths),
                "compatible_unique_paths": len(compatible_paths),
                "incompatible_unique_paths": len(incompatible_paths),
                "incompatible_examples": incompatible_paths[:20],
                "pre_augmentation_missing_transition_count": len(pre_missing),
                "official_edge_count": self.official_edge_count,
                "training_augmented_edge_count": self.training_augmented_edge_count,
                "training_augmented_node_count": self.training_augmented_node_count,
                "augmentation_edges": self.augmented_edges,
                "augmentation_nodes": self.augmented_nodes,
            }

            # ----------------------------------------------
            # 2.5 Verify taxonomy is acyclic
            # ----------------------------------------------
            self._check_acyclic(external)

            # ----------------------------------------------
            # 2.6 Save taxonomy metadata
            # ----------------------------------------------
            self.source = (
                "external_frozen_taxonomy_csv_view_1000_plus_training_option_b"
            )

            self.children = {
                parent: sorted(values)
                for parent, values in external.items()
            }

            self.csv_node_count = len(ids)
            self.csv_root_count = len(roots)
            self.csv_edge_count = sum(
                len(values)
                for values in external.values()
            )

            self.csv_compatible_training_paths = len(
                compatible_paths
            )

            self.csv_incompatible_training_paths = len(
                incompatible_paths
            )

            return

        # --------------------------------------------------
        # 3. EXTERNAL JSON TAXONOMY
        # --------------------------------------------------
        document = json.loads(
            taxonomy_json.read_text(encoding="utf-8")
        )

        raw = (
            document.get("children", document)
            if isinstance(document, dict)
            else None
        )

        if not isinstance(raw, dict) or ROOT not in raw:
            raise ValueError(
                "--taxonomy-json must map __ROOT__ and CWE nodes to child arrays"
            )

        external: Dict[str, set] = collections.defaultdict(set)

        for parent, children in raw.items():

            if (
                not isinstance(parent, str)
                or (
                    parent != ROOT
                    and not re.fullmatch(r"CWE-\d+", parent)
                )
            ):
                raise ValueError(
                    f"Invalid taxonomy parent {parent}"
                )

            if not isinstance(children, list):
                raise ValueError(
                    f"Taxonomy children of {parent} must be a list"
                )

            for child in children:

                if (
                    not isinstance(child, str)
                    or not re.fullmatch(r"CWE-\d+", child)
                ):
                    raise ValueError(
                        f"Invalid taxonomy child {child}"
                    )

                external[parent].add(child)

        official_nodes = {
            node for parent, children in external.items()
            for node in (([parent] if parent != ROOT else []) + list(children))
        }
        pre_missing = [
            {"path": list(path), "parent": parent, "child": child}
            for path in sorted(self.paths)
            for parent, child in zip((ROOT,) + path[:-1], path)
            if child not in external.get(parent, set())
        ]
        official_edges = [
            {"parent": parent, "child": child, "provenance": "supplied_taxonomy_json"}
            for parent, values in external.items() for child in values
        ]
        augmented_edges, augmented_nodes = self._augment_with_training_paths(
            external, self.paths, official_nodes
        )
        self.official_edges = official_edges
        self.augmented_edges = augmented_edges
        self.augmented_nodes = augmented_nodes
        self.official_edge_count = len(official_edges)
        self.training_augmented_edge_count = len(augmented_edges)
        self.training_augmented_node_count = len(augmented_nodes)

        # ----------------------------------------------
        # 3.1 Audit JSON training paths without
        #     rejecting the entire taxonomy.
        # ----------------------------------------------
        compatible_paths = []
        incompatible_paths = []

        for path in sorted(self.paths):

            failures = []

            for parent, child in zip(
                (ROOT,) + path[:-1],
                path
            ):

                if child not in external.get(parent, set()):

                    failures.append({
                        "parent": parent,
                        "child": child,
                        "reason": "EDGE_MISSING_FROM_JSON_TAXONOMY"
                    })

            if failures:

                incompatible_paths.append({
                    "path": list(path),
                    "failures": failures
                })

            else:
                compatible_paths.append(list(path))

            self.training_path_audit = {
                "total_unique_training_paths": len(self.paths),
                "compatible_unique_paths": len(compatible_paths),
                "incompatible_unique_paths": len(incompatible_paths),
                "incompatible_examples": incompatible_paths[:20],
                "pre_augmentation_missing_transition_count": len(pre_missing),
                "official_edge_count": self.official_edge_count,
                "training_augmented_edge_count": self.training_augmented_edge_count,
                "training_augmented_node_count": self.training_augmented_node_count,
                "augmentation_edges": self.augmented_edges,
                "augmentation_nodes": self.augmented_nodes,
            }


        # ----------------------------------------------
        # 3.2 Cycle detection and initialization
        # ----------------------------------------------
        self._check_acyclic(external)

        self.source = "external_taxonomy_plus_training_option_b"

        self.children = {
            parent: sorted(values)
            for parent, values in external.items()
        }

    # --------------------------------------------------
    # OPTION B: TRAINING-AUGMENTED TAXONOMY
    # --------------------------------------------------
    @staticmethod
    def _augment_with_training_paths(
        children: Dict[str, set],
        training_paths: set,
        official_nodes: set
    ) -> Tuple[List[dict], List[str]]:
        """Add missing transitions from training labels only, rejecting cycles."""
        augmented_edges: List[dict] = []
        augmented_nodes = set()

        def reaches(start: str, target: str) -> bool:
            stack, visited = [start], set()
            while stack:
                node = stack.pop()
                if node == target:
                    return True
                if node in visited:
                    continue
                visited.add(node)
                stack.extend(children.get(node, set()))
            return False

        for path in sorted(training_paths):
            parent = ROOT
            for child in path:
                children.setdefault(parent, set())
                children.setdefault(child, set())
                if child not in children[parent]:
                    if reaches(child, parent):
                        raise ValueError(
                            "Option B augmentation would introduce a taxonomy cycle: "
                            f"{parent} -> {child}"
                        )
                    children[parent].add(child)
                    augmented_edges.append({
                        "parent": parent, "child": child,
                        "provenance": "training_path_augmentation"
                    })
                if child not in official_nodes:
                    augmented_nodes.add(child)
                parent = child
        return augmented_edges, sorted(augmented_nodes)

    # --------------------------------------------------
    # 4. CYCLE DETECTION
    # --------------------------------------------------
    @staticmethod
    def _check_acyclic(
        children: Dict[str, set]
    ) -> None:

        visiting = set()
        visited = set()

        def visit(node: str) -> None:

            if node in visiting:
                raise ValueError(
                    f"Cycle detected in supplied CWE taxonomy at {node}"
                )

            if node in visited:
                return

            visiting.add(node)

            for child in children.get(node, set()):
                visit(child)

            visiting.remove(node)
            visited.add(node)

        visit(ROOT)

        for parent in list(children):
            visit(parent)

def htr(evidence: List[dict], taxonomy: Taxonomy, beam: int,
        weights: Tuple[float, float, float], depth: Optional[int] = None) -> dict:
    """Forward-only taxonomy-constrained CWE path decoding."""
    if not evidence:
        return {"path": [], "confidence": 0.0, "status": "NO_MATCHED_EVIDENCE", "ranking": []}

    def support(path: Tuple[str, ...]) -> List[dict]:
        return [item for item in evidence if tuple(item["path"][:len(path)]) == path]

    def components(path: Tuple[str, ...]) -> Tuple[float, float, float]:
        selected = support(path)
        if not selected:
            return 0.0, 0.0, 0.0
        total = sum(max(0.0, item["relevance"]) for item in evidence) + 1e-12
        nerp_support = sum(max(0.0, item["relevance"]) for item in selected) / total
        available = set(evidence[0]["available_phases"])
        covered = set().union(*(set(item["phases"]) for item in selected))
        phase_coverage = len(available & covered) / max(1, len(available))
        alignment = sum(max(0.0, item["relevance"]) * item["align_quality"]
                        for item in selected) / total
        return float(nerp_support), float(phase_coverage), float(alignment)

    def score(path: Tuple[str, ...]) -> float:
        return float(np.dot(weights, components(path)))

    if depth is None:
        depth = max((len(tuple(item.get("path", ()))) for item in evidence), default=0)
    # Rank complete evidence-backed paths directly. This supports terminal
    # labels at mixed hierarchy depths and avoids forcing shorter valid paths
    # through nonexistent descendants.
    complete_paths = sorted({tuple(item.get("path", ())) for item in evidence if item.get("path")})
    final = [(path, score(path)) for path in complete_paths]
    final.sort(key=lambda item: (-item[1], -len(item[0]), item[0]))
    if not final:
        return {"path": [], "confidence": 0.0, "status": "NO_SUPPORTED_PATH", "ranking": []}
    best, best_score = final[0]
    margin = max(0.0, best_score - final[1][1]) if len(final) > 1 else best_score
    nerp_support, phase_coverage, alignment = components(best)
    agreement = len(support(best)) / max(1, len(evidence))
    confidence = float(np.clip(
        0.35 * nerp_support + 0.25 * min(1.0, margin)
        + 0.20 * phase_coverage + 0.20 * agreement, 0.0, 1.0
    ))
    return {
        "path": list(best),
        "confidence": confidence,
        "confidence_type": "heuristic_not_probability_calibrated",
        "status": "SUPPORTED",
        "ranking": [{"path": list(path), "score": round(value, 6)} for path, value in final[:beam]],
        "components": {
            "nerp_support": nerp_support,
            "phase_coverage": phase_coverage,
            "alignment": alignment,
            "reference_agreement": agreement,
            "margin": float(margin),
        },
    }


def evaluate(patches: List[Patch], results: List[dict]) -> dict:
    """Evaluate all represented depths and hierarchy-aware complete-path agreement."""
    keys = [result["key"] for result in results]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate prediction keys supplied to evaluate()")
    by_key = {result["key"]: result for result in results}
    expected = {patch.key for patch in patches}
    missing = expected - set(by_key)
    if missing:
        raise ValueError(f"Missing predictions for {len(missing)} targets: {sorted(missing)[:3]}")

    metrics: Dict[str, Any] = {}
    max_depth = max((len(patch.label) for patch in patches), default=0)
    for depth in range(1, max_depth + 1):
        gold, predicted = [], []
        for patch in patches:
            if len(patch.label) < depth:
                continue
            predicted_path = tuple(by_key[patch.key].get("path", ()))
            gold.append(patch.label[depth - 1])
            predicted.append(predicted_path[depth - 1] if len(predicted_path) >= depth else "__ABSTAIN__")
        metrics[f"depth_{depth}"] = {
            "n": len(gold),
            "weighted_f1": float(f1_score(gold, predicted, average="weighted", zero_division=0)),
            "macro_f1": float(f1_score(gold, predicted, average="macro", zero_division=0)),
            "mcc": float(matthews_corrcoef(gold, predicted)) if gold else 0.0,
            "accuracy": float(np.mean([left == right for left, right in zip(gold, predicted)])) if gold else 0.0,
        }

    # PF rewards only the correctly predicted contiguous prefix. Unordered
    # set overlap can incorrectly reward a CWE predicted at the wrong level.
    fractions = []
    for patch in patches:
        gold_path = tuple(patch.label)
        predicted_path = tuple(by_key[patch.key].get("path", ()))
        prefix_length = 0
        for gold_node, predicted_node in zip(gold_path, predicted_path):
            if gold_node != predicted_node:
                break
            prefix_length += 1
        fractions.append(prefix_length / max(1, len(gold_path)))

    metrics["path_fraction_pf"] = float(np.mean(fractions)) if fractions else 0.0
    metrics["path_exact_accuracy"] = float(np.mean([
        tuple(by_key[patch.key].get("path", ())) == patch.label for patch in patches
    ])) if patches else 0.0
    metrics["abstention_rate"] = float(np.mean([
        not by_key[patch.key].get("path", ()) for patch in patches
    ])) if patches else 0.0
    metrics["evaluated_max_depth"] = max_depth
    metrics["path_fraction_definition"] = "mean_correct_contiguous_prefix_length_over_gold_path_length"
    return metrics

def parse_weights(value: str) -> Tuple[float, float, float, float, float]:
    try:
        values = tuple(float(part.strip()) for part in value.split(","))
    except ValueError as ex:
        raise argparse.ArgumentTypeError("PVR weights must be five comma-separated numbers") from ex
    if len(values) != 5 or not all(np.isfinite(values) for values in values):
        raise argparse.ArgumentTypeError("PVR weights must contain five finite values")
    if any(value < 0 for value in values):
        raise argparse.ArgumentTypeError("PVR weights must be non-negative")
    return values  # type: ignore[return-value]


def graph_to_json(graph: nx.MultiDiGraph) -> dict:
    return {
        "graph": dict(graph.graph),
        "nodes": [{"id": node, **attr} for node, attr in graph.nodes(data=True)],
        "edges": [{"src": src, "dst": dst, "key": key, **attr}
                  for src, dst, key, attr in graph.edges(keys=True, data=True)],
    }


def summarize_diagnostics(evidence_map: Dict[str, dict], split: str) -> dict:
    statuses = collections.Counter()
    core_modes = collections.Counter()
    total_refs = accepted = 0
    for item in evidence_map.values():
        core_modes[item.get("target_diagnostics", {}).get("core_mode", "unknown")] += 1
        for log in item.get("diagnostics", []):
            statuses[log.get("status", "unknown")] += 1
            total_refs += 1
            accepted += int(log.get("accepted_mappings", 0) > 0)
    summary = {
        "split": split,
        "target_samples": len(evidence_map),
        "reference_diagnostics": total_refs,
        "references_with_accepted_mappings": accepted,
        "core_modes": dict(core_modes),
        "reference_statuses": dict(statuses),
    }
    print(f"\n{split.upper()} DIAGNOSTICS\n" + json.dumps(summary, indent=2), flush=True)
    return summary


def write_excel(path: Path, summary: dict, patches: List[Patch], predictions: List[dict],
                evidence_map: Dict[str, dict]) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError as ex:
        raise RuntimeError("Excel output requires openpyxl; install it from requirements_v2.txt") from ex
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Summary"
    sheet.append(["Metric", "Value"])
    rows = [
        ("Schema version", summary["schema_version"]),
        ("Backend", summary["backend"]),
        ("Model", summary["model"]),
        ("Encoder", summary["encoder"]),
        ("Taxonomy source", summary["taxonomy_source"]),
        ("NERP scoring", summary.get("nerp_scoring", "not recorded")),
        ("NERP contrastive temperature", summary.get("nerp_contrastive_temperature", "not recorded")),
        ("HTR validation objective", summary.get("htr_validation_objective", "not recorded")),
        ("Train size", summary["sample_sizes"]["train"]),
        ("Validation size", summary["sample_sizes"]["validation"]),
        ("Test size", summary["sample_sizes"]["test"]),
        ("Path Fraction (PF)", summary["test_metrics"]["path_fraction_pf"]),
        ("Exact path accuracy", summary["test_metrics"]["path_exact_accuracy"]),
        ("Abstention rate", summary["test_metrics"]["abstention_rate"]),
    ]
    for depth in range(1, summary["test_metrics"].get("evaluated_max_depth", 0) + 1):
        metric = summary["test_metrics"][f"depth_{depth}"]
        rows.extend([
            (f"Depth {depth} Weighted F1", metric["weighted_f1"]),
            (f"Depth {depth} Macro F1", metric["macro_f1"]),
            (f"Depth {depth} MCC", metric["mcc"]),
            (f"Depth {depth} Accuracy", metric["accuracy"]),
        ])
    for row in rows:
        sheet.append(list(row))

    pred_sheet = workbook.create_sheet("Test Predictions")
    pred_sheet.append(["Target key", "Gold CWE path", "Predicted CWE path", "Confidence score", "Status"])
    patch_by_key = {patch.key: patch for patch in patches}
    for result in predictions:
        gold = patch_by_key[result["key"]].label
        pred_sheet.append([
            result["key"], " / ".join(gold), " / ".join(result.get("path", [])),
            result.get("confidence", 0.0), result.get("status", ""),
        ])

    evidence_sheet = workbook.create_sheet("NERP Evidence")
    evidence_sheet.append([
        "Target key", "NERP rank", "Reference key", "Reference CWE path",
        "NERP score", "Node score", "Edge score", "Node margin score",
        "Edge margin score", "Node margin", "Edge margin", "Edge coverage",
        "Phase coverage", "Role agreement", "Role pair count",
        "NERP scoring version", "PVR score", "TCPEA status",
    ])
    for target_key, item in evidence_map.items():
        for evidence in item.get("z", []):
            evidence_sheet.append([
                target_key, evidence.get("nerp_rank"), evidence.get("reference"),
                " / ".join(evidence.get("path", [])), evidence.get("nerp_score"),
                evidence.get("node_score"), evidence.get("edge_score"),
                evidence.get("node_margin_score"), evidence.get("edge_margin_score"),
                evidence.get("node_margin"), evidence.get("edge_margin"),
                evidence.get("edge_coverage"), evidence.get("phase_coverage"),
                evidence.get("role_agreement"), evidence.get("role_pair_count"),
                evidence.get("nerp_scoring_version"), evidence.get("pvr_score"),
                evidence.get("search_status"),
            ])

    diag_sheet = workbook.create_sheet("TCPEA Diagnostics")
    diag_sheet.append(["Target key", "Core mode", "Core nodes", "Core edges", "Reference key", "Status", "Attempts", "Accepted mappings", "Necessary condition"])
    for target_key, item in evidence_map.items():
        td = item.get("target_diagnostics", {})
        if not item.get("diagnostics"):
            diag_sheet.append([target_key, td.get("core_mode"), td.get("core_nodes"), td.get("core_edges")])
        for diagnostic in item.get("diagnostics", []):
            diag_sheet.append([
                target_key, td.get("core_mode"), td.get("core_nodes"), td.get("core_edges"),
                diagnostic.get("reference"), diagnostic.get("status"),
                diagnostic.get("attempts"), diagnostic.get("accepted_mappings"),
                diagnostic.get("necessary_condition"),
            ])

    for ws in workbook.worksheets:
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="34495E")
        for column_cells in ws.columns:
            max_length = max((len(str(cell.value or "")) for cell in column_cells), default=10)
            ws.column_dimensions[get_column_letter(column_cells[0].column)].width = min(max(max_length + 2, 12), 55)
    path.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(path)


def paired_accuracy_audit(patches: List[Patch], proposed: List[dict], baseline: List[dict],
                          iterations: int = 2000, seed: int = 42) -> dict:
    """Test-only descriptive statistics; not a valid post-selection significance claim."""
    a = {x["key"]: tuple(x.get("path", [])) for x in proposed}
    b = {x["key"]: tuple(x.get("path", [])) for x in baseline}
    correct_a = np.asarray([int(a[p.key] == p.label) for p in patches], dtype=float)
    correct_b = np.asarray([int(b[p.key] == p.label) for p in patches], dtype=float)
    gain = correct_a - correct_b
    n = len(patches)
    if n == 0:
        return {}
    successes = int(correct_a.sum())
    z = 1.96
    denom = 1 + z*z/n
    center = (successes/n + z*z/(2*n))/denom
    half_width = z*np.sqrt((successes/n)*(1-successes/n)/n + z*z/(4*n*n))/denom
    rng = np.random.default_rng(seed)
    sample_ids = rng.integers(0, n, size=(iterations, n))
    boot = gain[sample_ids].mean(axis=1)
    discordant_a = int(np.sum((correct_a == 1) & (correct_b == 0)))
    discordant_b = int(np.sum((correct_a == 0) & (correct_b == 1)))
    nd = discordant_a + discordant_b
    # Exact two-sided McNemar; descriptive because the test set has already
    # been inspected during prototype development.
    import math
    mcnemar = min(1.0, 2.0 * sum(math.comb(nd, j) for j in range(min(discordant_a, discordant_b)+1)) / (2**nd)) if nd else 1.0
    return {"n": n, "method": "paired exact path correctness",
            "proposed_accuracy": float(correct_a.mean()),
            "baseline_accuracy": float(correct_b.mean()),
            "accuracy_difference": float(gain.mean()),
            "difference_bootstrap_95pct": list(np.quantile(boot, [0.025, 0.975]).astype(float)),
            "proposed_accuracy_wilson_95pct": [float(max(0, center-half_width)), float(min(1, center+half_width))],
            "proposed_only_correct": discordant_a,
            "baseline_only_correct": discordant_b,
            "mcnemar_exact_two_sided_p_descriptive": float(mcnemar),
            "caveat": "Prior test inspection means these are descriptive, not confirmatory statistics."}

def label_distribution(patches: List[Patch]) -> dict:
    exact = collections.Counter(" / ".join(patch.label) for patch in patches)
    by_depth = {}
    max_depth = max((len(patch.label) for patch in patches), default=0)
    for depth in range(1, max_depth + 1):
        counts = collections.Counter(patch.label[depth - 1] for patch in patches if len(patch.label) >= depth)
        by_depth[f"depth_{depth}"] = dict(sorted(counts.items()))
    return {"exact_paths": dict(sorted(exact.items())), "by_depth": by_depth}



# ========================= CWEMap V4 extensions ==============================
# The extraction-cache schema is intentionally unchanged (see SCHEMA_VERSION).
# These modifications are separately versioned in RUN_VERSION and never alter
# historical provider-specific annotation files.

MATCH_ROLE_POLICY = "soft"
_V3_NODE_COMPATIBLE = node_compatible


def set_role_policy(policy: str) -> None:
    """Single-process experiment setting; no concurrency or mutable-data leaks."""
    global MATCH_ROLE_POLICY
    if policy not in {"strict", "soft", "off"}:
        raise ValueError("Role policy must be strict, soft, or off")
    MATCH_ROLE_POLICY = policy


def node_compatible(q_attr: Dict[str, Any], r_attr: Dict[str, Any]) -> bool:
    """V4: preserve phase/action and kind; use role constraints optionally.

    Soft never *forces* a mismatch for same-kind nodes solely because an LLM
    assigned different functional-role tags. Cross-kind matches still require
    two non-unknown, compatible, source-validated roles.
    """
    if MATCH_ROLE_POLICY == "strict":
        return _V3_NODE_COMPATIBLE(q_attr, r_attr)
    if q_attr.get("phase") != r_attr.get("phase"):
        return False
    if q_attr.get("phase") == "delta" and q_attr.get("action", "") != r_attr.get("action", ""):
        return False
    if q_attr.get("node_kind") == r_attr.get("node_kind"):
        return True
    if MATCH_ROLE_POLICY == "off":
        return False
    left = q_attr.get("functional_role", "unknown")
    right = r_attr.get("functional_role", "unknown")
    return left != "unknown" and right != "unknown" and roles_compatible(left, right)


class PhaseAwareRetriever(Retriever):
    """Phase-aware PVR with query-conditioned, three-phase MMR.

    Unlike the V4.1 implementation, candidate redundancy is measured against
    the references already selected for the current query, not against a
    query-independent maximum over the entire training set.
    """
    PHASE_WEIGHTS = (0.30, 0.25, 0.45)  # BEFORE, REPAIR, AFTER; fixed prior

    def __init__(self, train: List[Patch], queries: List[Patch], encoder: FrozenEncoder,
                 diversity: float = 0.0, max_per_repo: int = 0,
                 repo_repeat_penalty: float = 0.0):
        super().__init__(train, queries, encoder)
        self._encoder = encoder
        if not 0 <= diversity <= 1:
            raise ValueError("diversity must be in [0,1]")
        if repo_repeat_penalty < 0:
            raise ValueError("repo_repeat_penalty must be >= 0")
        self.diversity = float(diversity)
        self.max_per_repo = int(max_per_repo)
        self.repo_repeat_penalty = float(repo_repeat_penalty)
        texts: Dict[str, List[str]] = {
            "before": [scrub(p.phase_text("before")) for p in self.all],
            "repair": [scrub(p.phase_text("repair")) for p in self.all],
            "after": [scrub(p.phase_text("after")) for p in self.all],
        }
        self.phase_vectors: Dict[str, np.ndarray] = {}
        self.phase_similarity: Dict[str, np.ndarray] = {}
        for phase, phase_texts in texts.items():
            encoder.precompute(phase_texts)
            vectors = np.vstack([encoder.vector(text) for text in phase_texts])
            self.phase_vectors[phase] = vectors
            self.phase_similarity[phase] = vectors @ vectors[:len(train)].T
        before, repair, after = self.PHASE_WEIGHTS
        self.semantic = (before * self.phase_similarity["before"]
                         + repair * self.phase_similarity["repair"]
                         + after * self.phase_similarity["after"])

    def _pair_similarity(self, left: Patch, right: Patch) -> float:
        li, ri = self.index[left.key], self.index[right.key]
        before, repair, after = self.PHASE_WEIGHTS
        value = (before * float(np.dot(self.phase_vectors["before"][li], self.phase_vectors["before"][ri]))
                 + repair * float(np.dot(self.phase_vectors["repair"][li], self.phase_vectors["repair"][ri]))
                 + after * float(np.dot(self.phase_vectors["after"][li], self.phase_vectors["after"][ri])))
        return float(np.clip(value, 0.0, 1.0))

    def _diversify(self, initial: List[Tuple[Patch, float]], top_k: int) -> List[Tuple[Patch, float]]:
        """Greedy MMR with vectorized incremental redundancy updates.

        This is algebraically equivalent to taking the maximum _pair_similarity
        against every previously selected patch, but avoids the nested Python
        candidate-by-selected loop. The three phase dot products are evaluated
        in vectorized batches for each newly selected candidate.
        """
        if not initial:
            return []
        if self.diversity <= 0 and self.max_per_repo <= 0 and self.repo_repeat_penalty <= 0:
            return initial[:top_k]
        raw_scores = np.asarray([score for _, score in initial], dtype=float)
        low, high = float(raw_scores.min()), float(raw_scores.max())
        normalized = (raw_scores - low) / max(1e-9, high - low)
        candidate_indices = np.asarray(
            [self.index[candidate.key] for candidate, _ in initial], dtype=np.int64)
        candidate_before = self.phase_vectors["before"][candidate_indices]
        candidate_repair = self.phase_vectors["repair"][candidate_indices]
        candidate_after = self.phase_vectors["after"][candidate_indices]
        max_redundancy = np.zeros(len(initial), dtype=np.float64)
        before_w, repair_w, after_w = self.PHASE_WEIGHTS

        selected: List[Tuple[Patch, float]] = []
        selected_keys = set()
        repo_counts = collections.Counter()
        while len(selected) < top_k:
            best = None
            for idx, (candidate, raw) in enumerate(initial):
                if candidate.key in selected_keys:
                    continue
                count = repo_counts[candidate.repo]
                if self.max_per_repo and count >= self.max_per_repo:
                    continue
                repo_cost = self.repo_repeat_penalty * (count / (count + 1.0)) if count else 0.0
                adjusted = ((1.0 - self.diversity) * normalized[idx]
                            - self.diversity * float(max_redundancy[idx]) - repo_cost)
                tie_key = (-adjusted, -raw, candidate.key)
                if best is None or tie_key < best[0]:
                    best = (tie_key, idx, candidate, raw)
            if best is None:
                break

            _tie_key, selected_idx, candidate, raw = best
            selected_global_idx = candidate_indices[selected_idx]
            selected.append((candidate, float(raw)))
            selected_keys.add(candidate.key)
            repo_counts[candidate.repo] += 1

            # Keep the same per-phase float32 dot products and Python-float
            # weighted sum as _pair_similarity, then update each candidate's
            # maximum redundancy in one vectorized operation.
            sim_before = np.asarray(
                candidate_before @ self.phase_vectors["before"][selected_global_idx],
                dtype=np.float64)
            sim_repair = np.asarray(
                candidate_repair @ self.phase_vectors["repair"][selected_global_idx],
                dtype=np.float64)
            sim_after = np.asarray(
                candidate_after @ self.phase_vectors["after"][selected_global_idx],
                dtype=np.float64)
            similarities = np.clip(
                before_w * sim_before + repair_w * sim_repair + after_w * sim_after,
                0.0, 1.0)
            np.maximum(max_redundancy, similarities, out=max_redundancy)
        return selected

    def rank(self, patch: Patch, weights: Tuple[float, float, float, float, float],
             top_k: int) -> List[Tuple[Patch, float]]:
        index = self.index[patch.key]
        alpha, beta, gamma, delta, _legacy_global_redundancy_weight = weights
        # The global, query-independent redundancy term is intentionally omitted.
        score = (alpha * self.semantic[index]
                 + beta * self.patch_similarity[index]
                 + gamma * self.code_similarity[index]
                 + delta * self.completeness)
        order = np.lexsort((self.train_keys, -score))
        pool_size = min(len(self.train), max(top_k * 12, top_k))
        initial = [(self.train[j], float(score[j])) for j in order[:pool_size]]
        return self._diversify(initial, top_k)


class MultiViewRRFPhaseRetriever(PhaseAwareRetriever):
    """Multi-view reciprocal-rank fusion over BEFORE/REPAIR/AFTER and lexical views."""
    VIEW_WEIGHTS = {
        "before": 0.20,
        "repair": 0.25,
        "after": 0.20,
        "transition": 0.20,
        "structure": 0.15,
    }

    def __init__(self, train: List[Patch], queries: List[Patch], encoder: FrozenEncoder,
                 diversity: float = 0.0, max_per_repo: int = 0,
                 repo_repeat_penalty: float = 0.0, rrf_k0: int = 60):
        if rrf_k0 < 1:
            raise ValueError("rrf_k0 must be >= 1")
        super().__init__(train, queries, encoder, diversity, max_per_repo, repo_repeat_penalty)
        self.rrf_k0 = int(rrf_k0)

    def rank(self, patch: Patch, weights: Tuple[float, float, float, float, float],
             top_k: int) -> List[Tuple[Patch, float]]:
        index = self.index[patch.key]
        views = {
            "before": self.phase_similarity["before"][index],
            "repair": self.phase_similarity["repair"][index],
            "after": self.phase_similarity["after"][index],
            "transition": self.patch_similarity[index],
            "structure": self.code_similarity[index],
        }
        rrf = np.zeros(len(self.train), dtype=np.float64)
        for view_name, values in views.items():
            order = np.lexsort((self.train_keys, -values))
            ranks = np.empty(len(self.train), dtype=np.int32)
            for rank, train_idx in enumerate(order, 1):
                ranks[train_idx] = rank
            rrf += self.VIEW_WEIGHTS[view_name] / (self.rrf_k0 + ranks)
        maximum = sum(weight / (self.rrf_k0 + 1) for weight in self.VIEW_WEIGHTS.values())
        rrf = rrf / max(maximum, 1e-12)
        order = np.lexsort((self.train_keys, -rrf))
        pool_size = min(len(self.train), max(top_k * 12, top_k))
        initial = [(self.train[j], float(rrf[j])) for j in order[:pool_size]]
        return self._diversify(initial, top_k)


def create_retriever(train: List[Patch], queries: List[Patch], encoder: FrozenEncoder,
                     mode: str, diversity: float, max_per_repo: int,
                     repo_repeat_penalty: float = 0.0, rrf_k0: int = 60) -> Retriever:
    if mode == "legacy":
        if diversity or max_per_repo or repo_repeat_penalty:
            raise ValueError("legacy PVR requires diversity, repository cap and repeat penalty to be zero")
        return Retriever(train, queries, encoder)
    if mode == "phase":
        return PhaseAwareRetriever(train, queries, encoder, diversity=diversity,
                                   max_per_repo=max_per_repo,
                                   repo_repeat_penalty=repo_repeat_penalty)
    if mode == "rrf":
        return MultiViewRRFPhaseRetriever(train, queries, encoder, diversity=diversity,
                                          max_per_repo=max_per_repo,
                                          repo_repeat_penalty=repo_repeat_penalty,
                                          rrf_k0=rrf_k0)
    raise ValueError(f"Unknown PVR mode: {mode}")


def _merge_independent_units(unit_matches: List[dict], max_unit_votes: int = 3) -> dict:
    """Aggregate independent, COMPLETE unit mappings for one reference.

    No union mapping is asserted. Each retained unit keeps its own mapping and
    mapped edges. The final relevance is bounded by the top unit relevance;
    complementarity changes evidence quality and coverage, not proof validity.
    """
    if not unit_matches:
        raise ValueError("At least one matched unit required")
    ranked = sorted(unit_matches,
                    key=lambda item: (-item["relevance"], -item["fragment_edges"], item["fragment_index"]))
    chosen = [ranked[0]]
    for candidate in ranked[1:]:
        if len(chosen) >= max_unit_votes:
            break
        existing_phases = set().union(*(set(u["phases"]) for u in chosen))
        existing_nodes = set().union(*(set(u["_target_nodes"]) for u in chosen))
        nodes = set(candidate["_target_nodes"])
        jaccard = len(nodes & existing_nodes) / max(1, len(nodes | existing_nodes))
        if set(candidate["phases"]) - existing_phases or jaccard <= 0.5:
            chosen.append(candidate)
    best = dict(chosen[0])
    best.pop("_target_nodes", None)
    best["phases"] = sorted(set().union(*(set(item["phases"]) for item in chosen)))
    best["available_phases"] = ranked[0]["available_phases"]
    best["phase_coverage"] = len(set(best["phases"]) & set(best["available_phases"])) / max(1, len(best["available_phases"]))
    best["independent_unit_count"] = len(chosen)
    best["unit_consensus"] = float(np.mean([u["nerp_score"] for u in chosen]))
    best["independent_units"] = [
        {k: v for k, v in u.items() if k != "_target_nodes"}
        for u in chosen
    ]
    # Crediting phase diversity in HTR is explicit and label-independent.
    # Relevance must not exceed the strongest independently matched unit.
    best["relevance"] = float(chosen[0]["relevance"] * (
        0.9 + 0.1 * np.mean([u["relevance"] for u in chosen]) /
        max(1e-9, chosen[0]["relevance"])))
    best["align_quality"] = float(np.mean([u["align_quality"] for u in chosen]))
    best["fragment_quality_note"] = "multiple independent complete unit mappings; no asserted global graph isomorphism"
    return best


def align_target_v4(patch: Patch, retrieved: List[Tuple[Patch, float]], extractor: Extractor,
                    encoder: FrozenEncoder, budget: int, max_nodes: int, radius: int,
                    max_mappings: int, graph_dir: Optional[Path] = None,
                    max_cores: int = 12, fragment_nodes: int = 5,
                    max_unit_votes: int = 3,
                    anchor_policy: str = "structural",
                    ast_mode: str = "auto") -> Tuple[List[dict], List[dict], dict]:
    target_graph = materialize(patch, extractor.extract(patch), ast_mode=ast_mode)
    units = security_evidence_units(target_graph, max_cores=max_cores,
                                    fragment_nodes=fragment_nodes, radius=radius, max_nodes=max_nodes,
                                    anchor_policy=anchor_policy)
    phase_available = sorted({a["phase"] for _, a in target_graph.nodes(data=True)
                              if a["node_kind"] != "patch_change"})
    diag = {
        "target_nodes": target_graph.number_of_nodes(),
        "target_edges": target_graph.number_of_edges(),
        "core_nodes": max((unit.number_of_nodes() for unit in units), default=0),
        "core_edges": max((unit.number_of_edges() for unit in units), default=0),
        "core_mode": "multi_evidence_units" if units else "no_valid_unit",
        "anchor_policy": anchor_policy,
        "role_seed_count": sum(any(a.get("functional_role", "unknown") != "unknown"
                                   for _, a in unit.nodes(data=True)) for unit in units),
        "core_phases": sorted({a["phase"] for unit in units for _, a in unit.nodes(data=True)}),
        "available_phases": phase_available,
        "evidence_units": len(units),
        "unit_sizes": [{"nodes": u.number_of_nodes(), "edges": u.number_of_edges(),
                        "phases": u.graph.get("represented_phases", []),
                        "mode": u.graph.get("core_mode")} for u in units],
    }
    if graph_dir is not None:
        graph_dir.mkdir(parents=True, exist_ok=True)
        json_write(graph_dir / f"{sha(patch.key)}_target_graph.json", graph_to_json(target_graph))
        for idx, unit in enumerate(units):
            json_write(graph_dir / f"{sha(patch.key)}_unit_{idx:02d}.json", graph_to_json(unit))
    if not units:
        return [], [{"status": "NO_GROUNDED_EVIDENCE_UNIT", "reference": None}], diag
    refgraphs = []
    for refpatch, pvr_score in retrieved:
        refgraph = materialize(refpatch, extractor.extract(refpatch), ast_mode=ast_mode)
        refgraphs.append((refpatch, pvr_score, refgraph))
        if graph_dir is not None:
            json_write(graph_dir / f"{sha(refpatch.key)}_reference_graph.json", graph_to_json(refgraph))
    prime_graph_embeddings(encoder, list(units) + [refgraph for _, _, refgraph in refgraphs])
    evidence, logs = [], []
    for rank, (refpatch, pvr_score, refgraph) in enumerate(refgraphs, 1):
        accumulated_attempts = 0
        statuses = collections.Counter()
        rejection_reasons = collections.Counter()
        matches = []
        for unit_idx, unit in enumerate(units):
            remaining = budget - accumulated_attempts
            if remaining <= 0:
                statuses["BUDGET_EXHAUSTED"] += 1
                break
            unit_budget = min(remaining, max(100, budget // max(1, len(units))))
            mappings, status, attempts, _reason = tcpea_align(unit, refgraph, unit_budget, max_mappings)
            accumulated_attempts += attempts
            statuses[status] += 1
            if status == "NECESSARY_CONDITION_REJECTED" and _reason:
                rejection_reasons[str(_reason)] += 1
            if not mappings:
                continue
            scored = nerp_rank(unit, refgraph, mappings, encoder)
            if not scored:
                continue
            specificity = 0.60 + 0.40 * min(1.0, unit.graph.get("meaningful_edges", 0) / 4)
            scored.update({
                "available_phases": phase_available,
                "phase_coverage": len(scored["phases"]) / max(1, len(phase_available)),
                "meaningful_edges": unit.graph.get("meaningful_edges", 0),
                "matched_roles": sum(1 for q, r in scored["mapping"].items()
                                     if unit.nodes[q].get("functional_role", "unknown") != "unknown"
                                     and refgraph.nodes[r].get("functional_role", "unknown") != "unknown"),
                "fragment_index": unit_idx,
                "fragment_nodes": unit.number_of_nodes(),
                "fragment_edges": unit.number_of_edges(),
                "core_mode": unit.graph.get("core_mode"),
                "relevance": float(scored["nerp_score"] * specificity),
                "align_quality": float(scored["edge_score"] * specificity),
                "search_status": status,
                "_target_nodes": list(unit.nodes()),
            })
            matches.append(scored)
        primary_status = statuses.most_common(1)[0][0] if statuses else "NO_UNITS_SEARCHED"
        logs.append({
            "reference": refpatch.key,
            "status": "UNIT_MATCH" if matches else primary_status,
            "attempts": accumulated_attempts,
            "accepted_mappings": len(matches),
            "units_evaluated": sum(statuses.values()),
            "unit_statuses": dict(statuses),
            "necessary_rejection_reasons": dict(rejection_reasons),
            "budget": budget,
        })
        if matches:
            combined = _merge_independent_units(matches, max_unit_votes=max_unit_votes)
            evidence.append({"reference": refpatch.key, "pvr_score": float(pvr_score),
                             "pvr_rank": rank, **combined})
    evidence.sort(key=lambda item: (-item["relevance"], -item["pvr_score"], item["reference"]))
    for idx, item in enumerate(evidence, 1):
        item["nerp_rank"] = idx
    return evidence, logs, diag


# Feature-based HTR ranking. Candidate labels are first accessed HERE.
HTR_PRESETS = {
    # V4 baselines retained for paired comparison.
    "legacy": ("legacy", 0.0),
    "evidence": ("evidence", 0.0),
    "consensus": ("consensus", 0.0),
    "fusion20": ("evidence", 0.20),
    "fusion40": ("evidence", 0.40),
    "consensus20": ("consensus", 0.20),
    # V4.1: rank-discounted, repository-capped evidence aggregation.
    "ranked41": ("ranked41", 0.0),
    "contrastive41": ("contrastive41", 0.0),
    "contrastive41_fusion10": ("contrastive41", 0.10),
    # V4.4: validation-selected blends give PVR's independent rank signal
    # a larger, explicit role when contrastive evidence is ambiguous.
    "contrastive44_fusion25": ("contrastive41", 0.25),
    "contrastive44_fusion40": ("contrastive41", 0.40),
    "contrastive44_fusion55": ("contrastive41", 0.55),
}


def _valid_hierarchical_path(path: Tuple[str, ...], taxonomy: Taxonomy,
                             depth: Optional[int] = None) -> bool:
    """Accept any non-empty complete path whose every parent-child edge exists."""
    if not path or (depth is not None and len(path) != depth):
        return False
    return all(child in taxonomy.children.get(parent, [])
               for parent, child in zip((ROOT,) + path[:-1], path))


def _candidate_features(evidence: List[dict], retrieved: List[dict],
                        reference_paths: Dict[str, Tuple[str, ...]],
                        taxonomy: Taxonomy) -> Dict[Tuple[str, ...], dict]:
    pvr_votes = collections.Counter()
    for idx, item in enumerate(retrieved, 1):
        label = reference_paths.get(item["reference"], ())
        if _valid_hierarchical_path(tuple(label), taxonomy):
            pvr_votes[tuple(label)] += 1.0 / idx
    total_vote = sum(pvr_votes.values()) or 1.0
    all_mass = sum(max(0.0, float(e.get("relevance", 0))) for e in evidence) or 1.0
    grouping: Dict[Tuple[str, ...], List[dict]] = collections.defaultdict(list)
    for item in evidence:
        path = tuple(item.get("path", []))
        if _valid_hierarchical_path(path, taxonomy):
            grouping[path].append(item)
    features = {}
    for path, grouped in grouping.items():
        weights = [max(0.0, float(e.get("relevance", 0))) for e in grouped]
        mass = sum(weights)
        available = set(evidence[0].get("available_phases", PHASES))
        covered = set().union(*(set(e.get("phases", [])) for e in grouped))
        phase = len(covered & available) / max(1, len(available))
        alignment = sum(w * float(e.get("align_quality", 0)) for w, e in zip(weights, grouped)) / max(1e-9, mass)
        semantic = sum(w * float(e.get("nerp_score", 0)) for w, e in zip(weights, grouped)) / max(1e-9, mass)
        specificity = sum(w * min(1.0, float(e.get("meaningful_edges", 0)) / 4.0)
                          for w, e in zip(weights, grouped)) / max(1e-9, mass)
        independent = sum(w * min(1.0, float(e.get("independent_unit_count", 1)) / 3.0)
                          for w, e in zip(weights, grouped)) / max(1e-9, mass)
        repos = {e["reference"].split("::", 1)[0] for e in grouped}
        diversity = min(1.0, len(repos) / 3.0)
        normalized_vote = pvr_votes.get(path, 0.0) / total_vote
        features[path] = {
            "mass": min(1.0, mass / all_mass),
            "top": min(1.0, max(weights) / all_mass),
            "phase": phase,
            "alignment": min(1.0, max(0.0, alignment)),
            "semantic": min(1.0, max(0.0, semantic)),
            "specificity": specificity,
            "unit_support": independent,
            "repo_consensus": diversity,
            "pvr_vote": normalized_vote,
            "support_count": len(grouped),
        }
    return features


def _clip01(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = default
    if not np.isfinite(number):
        number = default
    return float(np.clip(number, 0.0, 1.0))


def _candidate_features_v41(evidence: List[dict], retrieved: List[dict],
                            reference_paths: Dict[str, Tuple[str, ...]],
                            taxonomy: Taxonomy) -> Dict[Tuple[str, ...], dict]:
    """Build conservative path evidence with rank discount and per-repository caps.

    A reference contributes only after a completed TCPEA mapping and NERP score.
    Multiple commits from one repository are capped to the strongest contribution
    for a candidate path; this prevents a prolific repository from masquerading as
    independent cross-project corroboration. PVR labels are used only here in HTR.
    """
    pvr_rank = {item["reference"]: index for index, item in enumerate(retrieved, 1)}
    pvr_votes = collections.Counter()
    for index, item in enumerate(retrieved, 1):
        path = tuple(reference_paths.get(item["reference"], ()))
        if _valid_hierarchical_path(path, taxonomy):
            pvr_votes[path] += 1.0 / index
    total_vote = sum(pvr_votes.values()) or 1.0

    grouped: Dict[Tuple[str, ...], List[dict]] = collections.defaultdict(list)
    for fallback_rank, item in enumerate(evidence, 1):
        path = tuple(item.get("path", ()))
        if not _valid_hierarchical_path(path, taxonomy):
            continue
        reference = str(item.get("reference", ""))
        if not reference:
            continue
        nrank = max(1, int(item.get("nerp_rank", fallback_rank) or fallback_rank))
        prank = max(1, int(item.get("pvr_rank", pvr_rank.get(reference, len(retrieved) + 1)) or 1))
        # NERP rank is primary; PVR rank is a weaker secondary prior.
        nerp_discount = 1.0 / np.log2(1.0 + nrank)
        pvr_discount = 1.0 / np.sqrt(float(prank))
        rank_discount = 0.75 * nerp_discount + 0.25 * pvr_discount

        relevance = _clip01(item.get("relevance", item.get("nerp_score", 0.0)))
        alignment = _clip01(item.get("align_quality", item.get("edge_score", 0.0)))
        semantic = _clip01(item.get("nerp_score", 0.0))
        phases = set(item.get("phases", []))
        available = set(item.get("available_phases", [])) or set(PHASES)
        phase_coverage = _clip01(item.get("phase_coverage",
            len(phases & available) / max(1, len(available))))
        specificity = _clip01(min(1.0, float(item.get("meaningful_edges", 0)) / 4.0))
        unit_support = _clip01(min(1.0, float(item.get("independent_unit_count", 1)) / 3.0))

        quality = (0.38 * relevance + 0.20 * alignment + 0.16 * semantic
                   + 0.12 * phase_coverage + 0.09 * specificity + 0.05 * unit_support)
        contribution = max(1e-9, quality * rank_discount)
        repo = reference.split("::", 1)[0]
        grouped[path].append({
            "reference": reference, "repo": repo, "contribution": float(contribution),
            "relevance": relevance, "alignment": alignment, "semantic": semantic,
            "phase_coverage": phase_coverage, "specificity": specificity,
            "unit_support": unit_support, "phases": phases, "available": available,
            "nerp_rank": nrank, "pvr_rank": prank,
            "rank_quality": float(nerp_discount),
        })

    # One strongest reference per repository and path. This is a cap, not a
    # claim that same-repository commits are duplicates or invalid evidence.
    repo_capped: Dict[Tuple[str, ...], List[dict]] = {}
    for path, items in grouped.items():
        best_by_repo: Dict[str, dict] = {}
        for item in items:
            old = best_by_repo.get(item["repo"])
            if old is None or (item["contribution"], -item["nerp_rank"], item["reference"]) > (
                    old["contribution"], -old["nerp_rank"], old["reference"]):
                best_by_repo[item["repo"]] = item
        repo_capped[path] = list(best_by_repo.values())

    path_mass = {path: sum(x["contribution"] for x in items)
                 for path, items in repo_capped.items()}
    total_mass = sum(path_mass.values()) or 1.0
    masses = {path: value / total_mass for path, value in path_mass.items()}
    if not masses:
        return {}
    sorted_masses = sorted(masses.values(), reverse=True)
    global_margin = (sorted_masses[0] - sorted_masses[1]) if len(sorted_masses) > 1 else sorted_masses[0]
    entropy = -sum(m * np.log(max(m, 1e-12)) for m in masses.values())
    normalized_entropy = (entropy / np.log(len(masses))) if len(masses) > 1 else 0.0

    features: Dict[Tuple[str, ...], dict] = {}
    for path, items in repo_capped.items():
        weights = np.asarray([x["contribution"] for x in items], dtype=float)
        denom = float(weights.sum()) or 1.0
        def weighted(field: str) -> float:
            return float(sum(w * float(item[field]) for w, item in zip(weights, items)) / denom)
        covered = set().union(*(x["phases"] for x in items))
        available = set().union(*(x["available"] for x in items)) or set(PHASES)
        features[path] = {
            "mass": float(masses[path]),
            "top": float(max(weights) / total_mass),
            "repo_consensus": min(1.0, len(items) / 3.0),
            "phase": len(covered & available) / max(1, len(available)),
            "alignment": weighted("alignment"),
            "semantic": weighted("semantic"),
            "specificity": weighted("specificity"),
            "unit_support": weighted("unit_support"),
            "rank_quality": weighted("rank_quality"),
            "pvr_vote": float(pvr_votes.get(path, 0.0) / total_vote),
            "support_count": len(items),
            "raw_reference_count": len(grouped[path]),
            "contrast_margin": float(max(0.0, masses[path] - max(
                [v for p, v in masses.items() if p != path] or [0.0]))),
            "global_margin": float(global_margin),
            "global_ambiguity": float(normalized_entropy),
            "supporting_references": [x["reference"] for x in sorted(
                items, key=lambda x: (-x["contribution"], x["reference"]))],
        }
    return features


def htr_v4(evidence: List[dict], retrieved: List[dict], taxonomy: Taxonomy,
           reference_paths: Dict[str, Tuple[str, ...]], beam: int,
           preset: str = "fusion20", no_match_policy: str = "abstain") -> dict:
    """HTR: forward-only evidence + retrieval-feature reasoning.

    - Only label metadata from historical references is consulted.
    - No labels are accessed in PVR, PGC, TCPEA or NERP.
    - Retrieved unaligned references are never silently treated as evidence.
    - Backoff to PVR voting is available only under an explicitly declared
      policy, with a distinct status in results and ablation comparisons.
    """
    if preset not in HTR_PRESETS:
        raise ValueError(f"Unknown HTR preset: {preset}")
    if no_match_policy not in {"abstain", "pvr_vote"}:
        raise ValueError("no_match_policy must be abstain or pvr_vote")
    if not evidence:
        if no_match_policy == "pvr_vote":
            votes = collections.Counter()
            for i, item in enumerate(retrieved, 1):
                label = tuple(reference_paths.get(item["reference"], ()))
                if _valid_hierarchical_path(label, taxonomy):
                    votes[label] += 1 / i
            if votes:
                path = sorted(votes, key=lambda k: (-votes[k], k))[0]
                return {"path": list(path), "status": "PVR_FALLBACK_NO_TCPEA_EVIDENCE",
                        "confidence": 0.0, "confidence_type": "uncalibrated_backoff",
                        "ranking": [{"path": list(k), "score": float(v)} for k, v in votes.most_common(beam)]}
        return {"path": [], "status": "NO_MATCHED_EVIDENCE", "confidence": 0.0, "ranking": []}
    if preset == "legacy":
        # This reproduces the V3 ranking component for controlled comparison.
        prediction = htr(evidence, taxonomy, beam, (0.60, 0.20, 0.20))
        prediction["strategy"] = "legacy"
        return prediction
    style, fusion = HTR_PRESETS[preset]
    if style in {"ranked41", "contrastive41"}:
        feature_map = _candidate_features_v41(evidence, retrieved, reference_paths, taxonomy)
    else:
        feature_map = _candidate_features(evidence, retrieved, reference_paths, taxonomy)
    if not feature_map:
        return {"path": [], "status": "NO_SUPPORTED_PATH", "confidence": 0.0, "ranking": []}

    def rank_score(f: dict) -> float:
        if style in {"ranked41", "contrastive41"}:
            evidence_score = (0.34 * f["mass"] + 0.12 * f["top"]
                              + 0.14 * f["repo_consensus"] + 0.12 * f["phase"]
                              + 0.10 * f["alignment"] + 0.09 * f["semantic"]
                              + 0.06 * f["rank_quality"] + 0.03 * f["unit_support"])
            if style == "contrastive41":
                evidence_score = 0.90 * evidence_score + 0.10 * f["contrast_margin"]
        elif style == "consensus":
            evidence_score = (0.34 * f["mass"] + 0.12 * f["top"] + 0.22 * f["repo_consensus"]
                              + 0.14 * f["phase"] + 0.12 * f["alignment"] + 0.06 * f["specificity"])
        else:
            evidence_score = (0.40 * f["mass"] + 0.18 * f["top"] + 0.13 * f["phase"]
                              + 0.10 * f["alignment"] + 0.10 * f["semantic"]
                              + 0.06 * f["specificity"] + 0.03 * f["unit_support"])
        return (1.0 - fusion) * evidence_score + fusion * f["pvr_vote"]

    # Hierarchical taxonomy-constrained BEAM decoding: parent prefixes are
    # evaluated before their children. Only evidence-supported full paths can
    # supply prefix mass. The candidate CWE labels appear only in this HTR.
    full_scores = {path: rank_score(features) for path, features in feature_map.items()}
    beam_paths = [()]
    terminal_scores: Dict[Tuple[str, ...], float] = {}
    max_depth = max((len(path) for path in full_scores), default=0)
    for level in range(1, max_depth + 1):
        expanded = []
        for prefix in beam_paths:
            # A supported path may itself be a terminal label even when the
            # external taxonomy contains deeper descendants.
            if prefix in full_scores:
                terminal_scores[prefix] = full_scores[prefix]
            parent = prefix[-1] if prefix else ROOT
            for child in taxonomy.children.get(parent, []):
                new_prefix = (*prefix, child)
                relevant = [score for path, score in full_scores.items()
                            if path[:level] == new_prefix]
                if not relevant:
                    continue
                # Prefix mass prioritizes supported branches; leaf paths of
                # different depths are retained independently as terminals.
                expanded.append((new_prefix, float(sum(relevant))))
        if not expanded:
            break
        expanded.sort(key=lambda item: (-item[1], item[0]))
        beam_paths = [path for path, _ in expanded[:beam]]
    for prefix in beam_paths:
        if prefix in full_scores:
            terminal_scores[prefix] = full_scores[prefix]
    ranking = sorted(terminal_scores.items(), key=lambda item: (-item[1], -len(item[0]), item[0]))
    if not ranking:
        return {"path": [], "status": "NO_BEAM_SUPPORTED_PATH", "confidence": 0.0, "ranking": []}
    best, best_score = ranking[0]
    runnerup_score = ranking[1][1] if len(ranking) > 1 else 0.0
    margin = max(0.0, best_score - runnerup_score)
    best_features = feature_map[best]
    return {
        "path": list(best),
        "status": "SUPPORTED",
        "strategy": preset,
        "confidence": float(np.clip(0.55 * best_score + 0.45 * margin, 0.0, 1.0)),
        "confidence_type": "uncalibrated_ranking_heuristic",
        "ranking": [{"path": list(path), "score": round(float(score), 7),
                     "features": feature_map[path]} for path, score in ranking[:beam]],
        "components": {"margin": float(margin), **feature_map[best]},
    }


def _reference_paths(train: List[Patch]) -> Dict[str, Tuple[str, ...]]:
    return {p.key: p.label for p in train}


def _read_saved_evidence(source: Path, split: str, patches: List[Patch],
                        train: List[Patch]) -> Dict[str, dict]:
    """Reuse saved structural/semantic evidence and rehydrate authoritative train labels."""
    manifest_path = source / "sample_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing source sample manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for manifest_key, selected in [("train", train), (split, patches)]:
        expected = [patch.key for patch in selected]
        if manifest.get(manifest_key) != expected:
            raise ValueError(
                f"Source {manifest_key} manifest mismatch: do not mix samples or splits"
            )

    evidence_path = source / f"{split}_evidence.json"
    data = json.loads(evidence_path.read_text(encoding="utf-8"))
    if not isinstance(data.get("items"), dict) or not data.get("fingerprint"):
        raise ValueError(f"Invalid saved evidence or missing fingerprint: {evidence_path}")
    items = data["items"]
    expected_targets = {patch.key for patch in patches}
    actual_targets = set(items)
    missing = expected_targets - actual_targets
    unexpected = actual_targets - expected_targets
    if missing or unexpected:
        raise ValueError(
            f"{split} evidence target mismatch: missing={len(missing)}, "
            f"unexpected={len(unexpected)}"
        )

    train_keys = {patch.key for patch in train}
    current_labels = {patch.key: tuple(patch.label) for patch in train}
    if any(not label for label in current_labels.values()):
        raise ValueError("Training partition contains an empty/ambiguous CWE path")

    for patch in patches:
        record = items[patch.key]
        if not isinstance(record, dict):
            raise ValueError(f"Malformed evidence record for target {patch.key}")
        retrieved = record.get("retrieved", [])
        aligned = record.get("z", [])
        if not isinstance(retrieved, list) or not isinstance(aligned, list):
            raise ValueError(f"Malformed retrieved/z evidence arrays for {patch.key}")

        retrieved_refs = []
        for reference in retrieved:
            ref_key = reference.get("reference") if isinstance(reference, dict) else None
            if ref_key not in train_keys:
                raise ValueError(f"Saved PVR reference outside current train split: {ref_key}")
            retrieved_refs.append(ref_key)
        if len(retrieved_refs) != len(set(retrieved_refs)):
            raise ValueError(f"Duplicate PVR references in saved evidence for {patch.key}")

        for item in aligned:
            if not isinstance(item, dict):
                raise ValueError(f"Malformed aligned evidence item for {patch.key}")
            ref_key = item.get("reference")
            if ref_key not in train_keys:
                raise ValueError(f"Saved SEA reference outside current train split: {ref_key}")
            if item.get("nerp_scoring_version") != "v4.4_local_contrastive":
                raise ValueError(
                    "HTR-only reuse requires v4.4_local_contrastive NERP evidence; "
                    "raw-cosine or unknown scoring versions cannot be reused."
                )
            # Structural/semantic evidence is unchanged. Only its historical
            # label metadata is rehydrated from the authoritative train split.
            item["path"] = list(current_labels[ref_key])
            item["path_source"] = "current_training_partition"
    return {patch.key: items[patch.key] for patch in patches}

def _save_results_v4(args, train: List[Patch], validation: List[Patch], test: List[Patch],
                     val_records: Dict[str, dict], test_records: Dict[str, dict],
                     selected: dict, grid: List[dict], taxonomy: Taxonomy,
                     run_meta: dict, extractor_calls: int, cache_hits: int, api_token_usage: Optional[dict] = None) -> None:
    references = _reference_paths(train)

    def predict(p: Patch, item: dict, strategy: dict) -> dict:
        prediction = htr_v4(item["z"], item["retrieved"], taxonomy, references,
                             args.beam, strategy["preset"], strategy["no_match_policy"])
        return {"key": p.key, **prediction}

    validation_preds = [predict(p, val_records[p.key], selected) for p in validation]
    test_preds = [predict(p, test_records[p.key], selected) for p in test]
    val_metrics = evaluate(validation, validation_preds)
    test_metrics = evaluate(test, test_preds)
    json_write(args.out / "validation_predictions.json", validation_preds)
    json_write(args.out / "test_predictions.json", test_preds)
    json_write(args.out / "test_predictions_with_ground_truth.json", [
        {**pred, "ground_truth_path": list(p.label)} for pred, p in zip(test_preds, test)
    ])
    # Standard baselines and test-label diagnostics computed after selection.
    majority_path = collections.Counter(p.label for p in train).most_common(1)[0][0]
    majority_preds = [{"key": p.key, "path": list(majority_path)} for p in test]
    top1_preds, vote_preds = [], []
    stage = {"n": len(test), "pvr_gold_path_recall_at_k": 0,
             "gold_survives_tcpea_nerp": 0, "targets_with_matched_evidence": 0,
             "final_correct": 0, "missed_at_pvr": [], "lost_during_alignment": [],
             "wrong_after_gold_survived": []}
    for p, prediction in zip(test, test_preds):
        record = test_records[p.key]
        retrieved = record["retrieved"]
        top = references[retrieved[0]["reference"]] if retrieved else ()
        top1_preds.append({"key": p.key, "path": list(top)})
        votes = collections.Counter()
        for idx, ref in enumerate(retrieved, 1):
            votes[references[ref["reference"]]] += 1 / idx
        winner = sorted(votes, key=lambda k: (-votes[k], k))[0] if votes else ()
        vote_preds.append({"key": p.key, "path": list(winner)})
        gold = tuple(p.label)
        hit = any(references[ref["reference"]] == gold for ref in retrieved)
        survived = any(tuple(e.get("path", [])) == gold for e in record["z"])
        stage["pvr_gold_path_recall_at_k"] += int(hit)
        stage["gold_survives_tcpea_nerp"] += int(survived)
        stage["targets_with_matched_evidence"] += int(bool(record["z"]))
        stage["final_correct"] += int(tuple(prediction["path"]) == gold)
        if not hit:
            stage["missed_at_pvr"].append(p.key)
        elif not survived:
            stage["lost_during_alignment"].append(p.key)
        elif tuple(prediction["path"]) != gold:
            stage["wrong_after_gold_survived"].append(p.key)
    baselines = {
        "training_majority": evaluate(test, majority_preds),
        "pvr_top1": evaluate(test, top1_preds),
        "pvr_rank_discounted_vote": evaluate(test, vote_preds),
    }
    paired = {"vs_" + name: paired_accuracy_audit(test, test_preds, preds)
              for name, preds in [("training_majority", majority_preds),
                                  ("pvr_top1", top1_preds),
                                  ("pvr_rank_discounted_vote", vote_preds)]}
    # Read-only counterfactual ablations: same saved evidence, no new calls.
    no_nerp_records = []
    for p in test:
        item = test_records[p.key]
        neutralized = [{**dict(e), "relevance": 1.0, "nerp_score": 0.5,
                        "align_quality": 1.0, "nerp_rank": 1}
                       for e in sorted(item["z"], key=lambda x: x.get("reference", ""))]
        no_nerp_records.append({"key": p.key, **htr_v4(
            neutralized, item["retrieved"], taxonomy, references,
            args.beam, selected["preset"], selected["no_match_policy"])})
    ablations = {"without_nerp_semantic_ranking": evaluate(test, no_nerp_records)}
    legacy_preds = [{"key": p.key, **htr_v4(test_records[p.key]["z"],
                    test_records[p.key]["retrieved"], taxonomy, references,
                    args.beam, "legacy", "abstain")} for p in test]
    ablations["v3_legacy_htr_on_same_evidence"] = evaluate(test, legacy_preds)
    # Additional full no-role experiment is executed only when specifically
    # requested and has its own saved evidence so the cost is transparent.
    if args.ablate_roles and args.stage == "full":
        no_roles_path = args.out / "test_no_roles_evidence.json"
        if not no_roles_path.is_file():
            raise RuntimeError("--ablate-roles requested but no-role evidence was not generated")
        roleless_records = json.loads(no_roles_path.read_text(encoding="utf-8"))
        roleless_preds = [predict(p, roleless_records[p.key], selected) for p in test]
        ablations["without_model_role_annotations"] = evaluate(test, roleless_preds)
    json_write(args.out / "stage_audit.json", stage)
    json_write(args.out / "baseline_metrics.json", baselines)
    json_write(args.out / "paired_statistics.json", paired)
    json_write(args.out / "ablation_metrics.json", ablations)
    diag_validation = summarize_diagnostics(val_records, "validation")
    diag_test = summarize_diagnostics(test_records, "test")
    summary = {**run_meta,
        "sample_sizes": {"train": len(train), "validation": len(validation), "test": len(test)},
        "label_distributions": {"train": label_distribution(train),
                                "validation": label_distribution(validation),
                                "test": label_distribution(test)},
        "test_exact_path_seen_in_training": sum(p.label in set(x.label for x in train) for p in test),
        "htr_selected": selected, "htr_validation_grid": grid,
        "validation_metrics": val_metrics, "test_metrics": test_metrics,
        "baselines": baselines, "ablations": ablations,
        "paired_statistics": paired, "stage_audit": stage,
        "validation_diagnostics": diag_validation, "test_diagnostics": diag_test,
        "api_successful_calls": extractor_calls, "graph_cache_hits": cache_hits,
        "api_token_usage": api_token_usage or {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
        "confidence_note": "Uncalibrated ranking heuristic, not a predicted probability",
        "paper_caveats": [
            "Development data and the previous 100 test samples have been repeatedly inspected; exploratory only.",
            "Lexical file-level graph, not full AST/interprocedural analysis.",
            "Without external taxonomy, the hierarchy is a train-path proxy.",
            "Independent local unit mappings do not establish a global tri-phase isomorphism.",
            "V4.3.3 uses CodeBERT-subword-bounded PVR file/phase representations, generated-artifact changed-region excerpts, exact duplicate phase-body handling, complete overlapping CodeBERT chunk processing without sampling, and optional Tree-sitter scope hints; graph inputs remain diff-derived.",
            "V4.3.3 retains query-conditioned three-phase MMR and five-view label-independent RRF; representation budgets are recorded in the run fingerprint.",
            "Structural anchor selection is the default; role-aware anchoring is an explicit ablation.",
        ],
    }
    json_write(args.out / "metrics.json", summary)
    with (args.out / "test_metrics.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["depth", "n", "weighted_f1", "macro_f1", "mcc", "accuracy", "path_fraction_pf"])
        for depth in range(1, test_metrics.get("evaluated_max_depth", 0) + 1):
            row = test_metrics[f"depth_{depth}"]
            writer.writerow([depth, row["n"], row["weighted_f1"], row["macro_f1"],
                             row["mcc"], row["accuracy"],
                             test_metrics["path_fraction_pf"] if depth == test_metrics.get("evaluated_max_depth") else ""])
    write_excel(args.out / "cwemap_results.xlsx", summary, test, test_preds, test_records)
    deepest_key = f"depth_{test_metrics.get('evaluated_max_depth', 0)}"
    print("\nFINAL V4.6 TEST METRICS", json.dumps({
        "deepest_evaluated_depth": test_metrics.get(deepest_key),
        "path_fraction_pf": test_metrics["path_fraction_pf"],
        "path_exact_accuracy": test_metrics["path_exact_accuracy"],
        "abstention_rate": test_metrics["abstention_rate"],
    }, indent=2), flush=True)
    print("All results written to:", args.out.resolve(), flush=True)


def _validation_selection(args, validation: List[Patch], val_records: Dict[str, dict],
                          taxonomy: Taxonomy, references: Dict[str, Tuple[str, ...]]) -> Tuple[dict, List[dict]]:
    if args.htr_preset == "auto":
        presets = list(HTR_PRESETS)
    else:
        presets = [args.htr_preset]
    fallbacks = ["abstain", "pvr_vote"] if args.select_backoff else [args.no_match_policy]
    grid = []
    for preset in presets:
        for fallback in fallbacks:
            predictions = [{"key": p.key, **htr_v4(val_records[p.key]["z"],
                           val_records[p.key]["retrieved"], taxonomy, references,
                           args.beam, preset, fallback)} for p in validation]
            metrics = evaluate(validation, predictions)
            depth_rows = [value for key, value in metrics.items() if key.startswith("depth_")]
            macro_f1 = float(np.mean([row["macro_f1"] for row in depth_rows])) if depth_rows else 0.0
            weighted_f1 = float(np.mean([row["weighted_f1"] for row in depth_rows])) if depth_rows else 0.0
            exact_accuracy = metrics["path_exact_accuracy"]
            path_fraction = metrics["path_fraction_pf"]
            # V4.6 averages the predeclared balanced classification objective
            # over all represented hierarchy depths, not a hard-coded level 3.
            selection_score = (0.40 * macro_f1 + 0.30 * weighted_f1
                               + 0.20 * exact_accuracy + 0.10 * path_fraction)
            grid.append({"preset": preset, "no_match_policy": fallback,
                         "exact_accuracy": exact_accuracy,
                         "path_fraction_pf": path_fraction,
                         "macro_f1": macro_f1, "weighted_f1": weighted_f1,
                         "selection_score": selection_score,
                         "abstention_rate": metrics["abstention_rate"]})
    # Fixed order is the final tie-breaker. No TEST labels are read.
    best = max(range(len(grid)), key=lambda i: (grid[i]["selection_score"],
                        grid[i]["macro_f1"], grid[i]["exact_accuracy"], -i))
    chosen = {"preset": grid[best]["preset"],
              "no_match_policy": grid[best]["no_match_policy"]}
    print("V4.6 HTR selected using VALIDATION ONLY:", chosen,
          "validation score:", grid[best], flush=True)
    return chosen, grid



def parse_int_grid(value: str) -> List[int]:
    try:
        values = sorted(set(int(part.strip()) for part in value.split(",") if part.strip()))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Expected comma-separated positive integers") from exc
    if not values or any(item <= 0 for item in values):
        raise argparse.ArgumentTypeError("Top-K grid must contain positive integers")
    return values



def representation_policy_from_args(args) -> Dict[str, int]:
    return {
        "pvr_file_tokens": args.pvr_file_token_budget,
        "pvr_phase_tokens": args.pvr_phase_token_budget,
        "graph_file_tokens": args.graph_file_token_budget,
        "graph_phase_tokens": args.graph_phase_token_budget,
        "generated_phase_tokens": args.generated_phase_token_budget,
        "prompt_file_tokens": args.prompt_file_token_budget,
        "prompt_phase_tokens": args.prompt_phase_token_budget,
        "generated_min_chars": args.generated_min_chars,
        "generated_long_line": args.generated_long_line,
        "diff_window_tokens": args.diff_window_tokens,
        "diff_exact_token_limit": args.diff_exact_token_limit,
        "max_diff_regions": args.max_diff_regions,
        "diff_context_tokens": args.diff_context_tokens,
    }


def configure_patches(patches: Sequence[Patch], policy: Dict[str, int],
                      tokenizer=None, tokenizer_name: str = "") -> None:
    for patch in patches:
        patch.configure_representation(policy, tokenizer=tokenizer,
                                       tokenizer_name=tokenizer_name)


def run_representation_audit(args, train: List[Patch], validation: List[Patch]) -> None:
    """Dataset representation audit; reads TRAIN/VALIDATION only and makes no model/API calls."""
    file_rows: List[dict] = []
    patch_rows: List[dict] = []
    split_summary: List[dict] = []
    for split, patches in (("train", train), ("validation", validation)):
        split_raw_tokens = split_selected_pvr = split_selected_graph = 0
        split_raw_subwords = split_selected_pvr_subwords = 0
        split_generated_files = split_total_files = 0
        split_duplicate_bodies = split_raw_duplicate_bodies = 0
        split_raw_chars = 0
        for patch in patches:
            raw_records = patch.file_records()
            pvr_records = patch.analysis_file_records("pvr")
            graph_records = patch.analysis_file_records("graph")
            pvr_by_name = {x["file_name"]: x for x in pvr_records}
            graph_by_name = {x["file_name"]: x for x in graph_records}
            pvr_stats = patch.representation_stats("pvr")
            graph_stats = patch.representation_stats("graph")
            generated_count = 0
            duplicate_count = 0
            for raw in raw_records:
                name = str(raw.get("file_name", "<unknown>"))
                pvr_item = pvr_by_name.get(name, {})
                graph_item = graph_by_name.get(name, {})
                pmeta = pvr_item.get("representation", {})
                gmeta = graph_item.get("representation", {})
                is_generated = bool(pmeta.get("is_generated", False))
                generated_count += int(is_generated)
                duplicate_flags = [key for key in ("duplicate_before_of", "duplicate_after_of", "duplicate_context_of")
                                   if key in pmeta]
                raw_duplicate_flags = [key for key in ("raw_duplicate_before_of", "raw_duplicate_after_of", "raw_duplicate_context_of")
                                       if key in pmeta]
                duplicate_count += len(duplicate_flags)
                raw_duplicate_count = len(raw_duplicate_flags)
                split_raw_duplicate_bodies += raw_duplicate_count
                raw_before = str(raw.get("before", "") or "")
                raw_after = str(raw.get("after", "") or "")
                raw_tokens = (count_code_tokens(raw_before) + count_code_tokens(raw_after)
                              + count_code_tokens(str(raw.get("method_context", "") or "")))
                raw_chars = len(raw_before) + len(raw_after)
                pvr_tokens = (int(pmeta.get("selected_before_tokens", 0))
                              + int(pmeta.get("selected_after_tokens", 0)))
                graph_tokens = (int(gmeta.get("selected_before_tokens", 0))
                                + int(gmeta.get("selected_after_tokens", 0)))
                raw_subwords = (sum(int(pmeta.get(key) or 0) for key in (
                    "raw_before_subwords", "raw_after_subwords", "raw_context_subwords"))
                    if pmeta.get("raw_before_subwords") is not None else None)
                pvr_subwords = (sum(int(pmeta.get(key) or 0) for key in (
                    "selected_before_subwords", "selected_after_subwords", "selected_context_subwords"))
                    if pmeta.get("selected_before_subwords") is not None else None)
                file_rows.append({
                    "split": split, "patch_key": patch.key, "repo": patch.repo,
                    "commit_id": patch.commit_id, "file_name": name,
                    "file_kind": pmeta.get("kind", "unknown"),
                    "generated_reasons": ";".join(pmeta.get("reasons", [])),
                    "raw_chars": raw_chars, "raw_tokens": raw_tokens,
                    "raw_codebert_subwords": raw_subwords,
                    "raw_before_codebert_subwords": pmeta.get("raw_before_subwords"),
                    "raw_after_codebert_subwords": pmeta.get("raw_after_subwords"),
                    "pvr_selected_tokens": pvr_tokens,
                    "pvr_selected_codebert_subwords": pvr_subwords,
                    "pvr_before_codebert_subwords": pmeta.get("selected_before_subwords"),
                    "pvr_after_codebert_subwords": pmeta.get("selected_after_subwords"),
                    "graph_selected_tokens": graph_tokens,
                    "pvr_representation_method": pmeta.get("representation_method", ""),
                    "changed_region_count": pmeta.get("changed_region_count", 0),
                    "selected_changed_region_count": pmeta.get("selected_changed_region_count", 0),
                    "anchor_fallback": pmeta.get("anchor_fallback", False),
                    "diff_anchor_count": pmeta.get("diff_anchor_count", 0),
                    "raw_changed_region_count": pmeta.get("raw_changed_region_count", 0),
                    "region_budget_truncated_count": pmeta.get("region_budget_truncated_count", 0),
                    "region_budget_skipped_count": pmeta.get("region_budget_skipped_count", 0),
                    "region_selection_strategy": pmeta.get("region_selection_strategy", ""),
                    "selected_region_ids": json.dumps(pmeta.get("selected_region_ids", [])),
                    "raw_before_sha256": pmeta.get("raw_before_sha256", ""),
                    "raw_after_sha256": pmeta.get("raw_after_sha256", ""),
                    "selected_before_sha256": pmeta.get("selected_before_sha256", ""),
                    "selected_after_sha256": pmeta.get("selected_after_sha256", ""),
                    "raw_duplicate_before_of": pmeta.get("raw_duplicate_before_of", ""),
                    "raw_duplicate_after_of": pmeta.get("raw_duplicate_after_of", ""),
                    "raw_duplicate_context_of": pmeta.get("raw_duplicate_context_of", ""),
                    "duplicate_before_of": pmeta.get("duplicate_before_of", ""),
                    "duplicate_after_of": pmeta.get("duplicate_after_of", ""),
                    "duplicate_context_of": pmeta.get("duplicate_context_of", ""),
                })
                split_raw_tokens += raw_tokens
                split_raw_chars += raw_chars
                split_selected_pvr += pvr_tokens
                split_selected_graph += graph_tokens
                if raw_subwords is not None:
                    split_raw_subwords += raw_subwords
                if pvr_subwords is not None:
                    split_selected_pvr_subwords += pvr_subwords
                split_total_files += 1
            split_generated_files += generated_count
            split_duplicate_bodies += duplicate_count
            patch_rows.append({
                "split": split, "patch_key": patch.key, "repo": patch.repo,
                "commit_id": patch.commit_id, "file_count": pvr_stats["file_count"],
                "generated_file_count": pvr_stats["generated_file_count"],
                "duplicate_phase_body_count": pvr_stats["duplicate_phase_body_count"],
                "selected_duplicate_phase_body_count": pvr_stats["selected_duplicate_phase_body_count"],
                "raw_duplicate_phase_body_count": pvr_stats["raw_duplicate_phase_body_count"],
                "raw_code_tokens": pvr_stats["raw_code_tokens"],
                "pvr_selected_code_tokens": pvr_stats["selected_code_tokens"],
                "raw_codebert_subwords": pvr_stats["raw_code_subwords"],
                "pvr_selected_codebert_subwords": pvr_stats["selected_code_subwords"],
                "pvr_phase_subwords": pvr_stats["phase_subwords"],
                "graph_selected_code_tokens": graph_stats["selected_code_tokens"],
                "pvr_token_reduction_fraction": pvr_stats["token_reduction_fraction"],
                "pvr_subword_reduction_fraction": pvr_stats["subword_reduction_fraction"],
            })
        split_summary.append({
            "split": split, "patches": len(patches), "files": split_total_files,
            "generated_files": split_generated_files,
            "generated_file_share": split_generated_files / max(1, split_total_files),
            "duplicate_phase_bodies": split_duplicate_bodies,
            "selected_duplicate_phase_bodies": split_duplicate_bodies,
            "raw_duplicate_phase_bodies": split_raw_duplicate_bodies,
            "raw_chars": split_raw_chars, "raw_tokens": split_raw_tokens,
            "pvr_selected_tokens": split_selected_pvr,
            "raw_codebert_subwords": split_raw_subwords if patches and patches[0].representation_tokenizer is not None else None,
            "pvr_selected_codebert_subwords": split_selected_pvr_subwords if patches and patches[0].representation_tokenizer is not None else None,
            "graph_selected_tokens": split_selected_graph,
            "pvr_token_reduction_fraction": max(0.0, 1.0 - split_selected_pvr / split_raw_tokens)
                if split_raw_tokens else 0.0,
            "pvr_subword_reduction_fraction": (
                max(0.0, 1.0 - split_selected_pvr_subwords / split_raw_subwords)
                if split_raw_subwords else (0.0 if patches and patches[0].representation_tokenizer is not None else None)
            ),
        })

    args.out.mkdir(parents=True, exist_ok=True)
    json_write(args.out / "sample_manifest.json", {
        "train": [p.key for p in train], "validation": [p.key for p in validation],
        "test": [], "seed": args.seed,
        "sampling": "original TreeVul train/validation partitions; distinct commits; no test split loaded",
        "test_split_loaded": False,
    })
    report = {
        "schema_version": RUN_VERSION, "stage": "representation-audit",
        "train_samples": len(train), "validation_samples": len(validation),
        "test_samples_loaded": 0,
        "representation_policy": representation_policy_from_args(args),
        "pvr_budget_unit": "CodeBERT subword tokens" if train and train[0].representation_tokenizer is not None else "lexical code tokens (hash/fallback mode)",
        "pvr_tokenizer": train[0].representation_tokenizer_name if train and train[0].representation_tokenizer is not None else None,
        "split_summary": split_summary,
        "patch_count": len(patch_rows), "file_count": len(file_rows),
        "generated_file_count": sum(bool("generated_artifact" == row["file_kind"]) for row in file_rows),
        "duplicate_phase_body_count": sum(
            sum(bool(row[key]) for key in ("duplicate_before_of", "duplicate_after_of", "duplicate_context_of"))
            for row in file_rows),
        "selected_duplicate_phase_body_count": sum(
            sum(bool(row[key]) for key in ("duplicate_before_of", "duplicate_after_of", "duplicate_context_of"))
            for row in file_rows),
        "raw_duplicate_phase_body_count": sum(
            sum(bool(row[key]) for key in ("raw_duplicate_before_of", "raw_duplicate_after_of", "raw_duplicate_context_of"))
            for row in file_rows),
        "test_policy": "No test partition was loaded or inspected by this representation audit.",
        "model_calls": 0, "encoder_loaded": False,
        "tokenizer_loaded": bool(train and train[0].representation_tokenizer is not None),
    }
    json_write(args.out / "representation_audit.json", report)
    for filename, rows in (("representation_audit_summary.csv", split_summary),
                           ("representation_audit_patches.csv", patch_rows),
                           ("representation_audit_files.csv", file_rows)):
        if rows:
            with (args.out / filename).open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
    print("\nCWEMap V4.3.3 REPRESENTATION AUDIT", flush=True)
    for row in split_summary:
        print(f"{row['split']:12s} patches={row['patches']:4d} files={row['files']:5d} "
              f"generated={row['generated_files']:5d} ({row['generated_file_share']:.1%}) "
              f"raw_lexical={row['raw_tokens']:,} pvr_lexical={row['pvr_selected_tokens']:,} "
              f"lexical_reduction={row['pvr_token_reduction_fraction']:.1%} "
              f"raw_subwords={row['raw_codebert_subwords'] if row['raw_codebert_subwords'] is not None else 'n/a'} "
              f"pvr_subwords={row['pvr_selected_codebert_subwords'] if row['pvr_selected_codebert_subwords'] is not None else 'n/a'} "
              f"subword_reduction={row['pvr_subword_reduction_fraction'] if row['pvr_subword_reduction_fraction'] is not None else 'n/a'}", flush=True)
    print("Saved representation audit to:", args.out.resolve(), flush=True)

def run_pvr_audit(args, train: List[Patch], validation: List[Patch], tokenizer=None) -> None:
    """Retrieval-only audit with resumable rankings and cached pairwise diagnostics.

    PVR rankings for every requested configuration are completed and checkpointed
    before any validation labels are accessed. Pairwise lexical/structural
    similarities are computed once per query/configuration from cached sparse
    TF-IDF matrices, then reused for every K value.
    """
    max_k = max(args.audit_topk)
    encoder = FrozenEncoder(args.encoder, args.device,
                            max_length=args.encoder_max_length,
                            chunk_overlap=args.encoder_chunk_overlap,
                            max_chunks_per_text=args.encoder_max_chunks_per_text,
                            tokenizer=tokenizer)
    config_specs = {
        "legacy": ("legacy", 0.0, 0.0),
        "phase": ("phase", 0.0, 0.0),
        "phase_mmr": ("phase", args.retrieval_diversity, args.repo_repeat_penalty),
        "rrf": ("rrf", 0.0, 0.0),
        "rrf_mmr": ("rrf", args.retrieval_diversity, args.repo_repeat_penalty),
    }
    unknown = sorted(set(args.audit_modes) - set(config_specs))
    if unknown:
        raise ValueError(f"Unknown --audit-modes values: {unknown}")

    args.out.mkdir(parents=True, exist_ok=True)
    checkpoint_dir = args.out / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    train_by_key = {patch.key: patch for patch in train}
    validation_keys = {patch.key for patch in validation}
    def _split_content_digest(patches: List[Patch]) -> str:
        # Include all PVR views so a checkpoint cannot be reused if patch content
        # changes while commit keys and split membership remain the same.
        payload = []
        for patch in patches:
            payload.append("\t".join((
                patch.key,
                sha(patch.semantic_text()),
                sha(patch.transition_text()),
                sha(patch.structural_text()),
                sha(patch.phase_text("before")),
                sha(patch.phase_text("repair")),
                sha(patch.phase_text("after")),
            )))
        return sha("\n".join(payload))

    train_keys_digest = _split_content_digest(train)
    validation_keys_digest = _split_content_digest(validation)
    source_digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    rankings: Dict[str, Dict[str, List[Tuple[Patch, float]]]] = {}
    retrievers: Dict[str, Retriever] = {}

    # Stage A: complete all label-blind retrieval rankings first.
    for config_name in args.audit_modes:
        mode, diversity, repo_penalty = config_specs[config_name]
        signature_payload = {
            "run_version": RUN_VERSION,
            "source_sha256": source_digest,
            "config": config_name,
            "train_keys_sha256": train_keys_digest,
            "validation_keys_sha256": validation_keys_digest,
            "max_k": max_k,
            "pvr_weights": list(args.pvr_weights),
            "diversity": diversity,
            "repo_repeat_penalty": repo_penalty,
            "rrf_k0": args.rrf_k0,
            "encoder": args.encoder,
            "encoder_max_length": args.encoder_max_length,
            "encoder_chunk_overlap": args.encoder_chunk_overlap,
        }
        signature = sha(json.dumps(signature_payload, sort_keys=True))
        checkpoint = checkpoint_dir / f"rankings_{config_name}.jsonl"
        per_query: Dict[str, List[Tuple[Patch, float]]] = {}

        if checkpoint.exists():
            raw_lines = checkpoint.read_bytes().splitlines(keepends=True)
            if not raw_lines:
                raise RuntimeError(f"Empty PVR checkpoint: {checkpoint}")
            try:
                header = json.loads(raw_lines[0])
            except Exception as exc:
                raise RuntimeError(f"Invalid PVR checkpoint header: {checkpoint}") from exc
            if header.get("type") != "header" or header.get("signature") != signature:
                raise RuntimeError(
                    f"PVR checkpoint signature mismatch for {config_name}; "
                    "use a new output directory rather than mixing experiments"
                )
            valid_lines = [raw_lines[0]]
            for line_no, raw in enumerate(raw_lines[1:], 2):
                try:
                    item = json.loads(raw)
                except Exception:
                    # Only a truncated final line can be discarded safely.
                    if line_no == len(raw_lines) and not raw.endswith(b"\n"):
                        break
                    raise RuntimeError(f"Corrupt checkpoint line {line_no}: {checkpoint}")
                key = item.get("query_key")
                if key not in validation_keys or key in per_query:
                    raise RuntimeError(f"Invalid/duplicate query key in {checkpoint}: {key}")
                restored = []
                for candidate in item.get("ranked", []):
                    ref_key = candidate.get("reference_key")
                    if ref_key not in train_by_key:
                        raise RuntimeError(f"Unknown reference key in {checkpoint}: {ref_key}")
                    restored.append((train_by_key[ref_key], float(candidate["score"])))
                per_query[key] = restored
                valid_lines.append(raw)
            # Remove a potentially truncated final JSONL record before appending.
            if len(valid_lines) != len(raw_lines):
                checkpoint.write_bytes(b"".join(valid_lines))
            print(f"[{config_name}] resumed {len(per_query)}/{len(validation)} queries", flush=True)
        else:
            with checkpoint.open("w", encoding="utf-8") as handle:
                handle.write(json.dumps({"type": "header", "signature": signature,
                                         "metadata": signature_payload}) + "\n")
                handle.flush()
                os.fsync(handle.fileno())

        retriever = create_retriever(
            train, validation, encoder, mode, diversity, 0,
            repo_repeat_penalty=repo_penalty, rrf_k0=args.rrf_k0)
        retrievers[config_name] = retriever

        missing = [q for q in validation if q.key not in per_query]
        if missing:
            with checkpoint.open("a", encoding="utf-8") as handle:
                for i, query in enumerate(missing, 1):
                    ranked = retriever.rank(query, args.pvr_weights, max_k)
                    per_query[query.key] = ranked
                    handle.write(json.dumps({
                        "query_key": query.key,
                        "ranked": [
                            {"reference_key": ref.key, "score": float(score)}
                            for ref, score in ranked
                        ],
                    }, ensure_ascii=False) + "\n")
                    handle.flush()
                    if i % 10 == 0:
                        os.fsync(handle.fileno())
                    print(f"[{config_name} {len(per_query)}/{len(validation)}] "
                          f"{query.commit_id[:12]} retrieved={len(ranked)}", flush=True)
                os.fsync(handle.fileno())
        if len(per_query) != len(validation):
            raise RuntimeError(f"Incomplete rankings for {config_name}: {len(per_query)}/{len(validation)}")
        rankings[config_name] = per_query
        print(f"[{config_name}] checkpoint complete: {checkpoint}", flush=True)

    # Stage B: labels are read only after all configurations have complete rankings.
    summary_rows = []
    ranking_rows = []
    label_counts = collections.Counter(tuple(p.label) for p in train)
    train_transitions = [patch.transition_text() for patch in train]
    train_structures = [patch.structural_text() for patch in train]

    for config_name in args.audit_modes:
        per_query = rankings[config_name]
        retriever = retrievers[config_name]

        # Each fitted vectorizer is trained on the same training partition. Cache
        # one sparse row per training patch; do not transform pairs inside loops.
        transition_matrix = retriever.patch_vectorizer.transform(train_transitions).tocsr()
        structure_matrix = retriever.code_vectorizer.transform(train_structures).tocsr()
        train_index = {patch.key: i for i, patch in enumerate(train)}

        metric_lists = {
            k: {name: [] for name in (
                "hits", "reciprocal", "ndcg", "precision", "unique_repos",
                "repeat_share", "pairwise_similarity", "near_duplicate_share",
                "gold_path_recall")}
            for k in args.audit_topk
        }

        for query in validation:
            ranked_max = per_query[query.key]
            indices = np.asarray([train_index[ref.key] for ref, _ in ranked_max], dtype=np.int64)
            if len(indices) >= 2:
                trans = transition_matrix[indices]
                struct = structure_matrix[indices]
                pairwise = 0.5 * ((trans @ trans.T).toarray() +
                                  (struct @ struct.T).toarray())
            else:
                pairwise = np.zeros((len(indices), len(indices)), dtype=np.float64)

            for k in args.audit_topk:
                ranked = ranked_max[:k]
                n = len(ranked)
                relevant_ranks = [rank for rank, (reference, _score) in enumerate(ranked, 1)
                                  if reference.label == query.label]
                relevant_total = label_counts.get(tuple(query.label), 0)
                hit = float(bool(relevant_ranks))
                reciprocal = 1.0 / min(relevant_ranks) if relevant_ranks else 0.0
                dcg = sum(1.0 / np.log2(rank + 1.0) for rank in relevant_ranks)
                ideal_count = min(k, relevant_total)
                idcg = sum(1.0 / np.log2(rank + 1.0)
                           for rank in range(1, ideal_count + 1))
                repos = [reference.repo for reference, _ in ranked]
                repo_counts = collections.Counter(repos)
                pair_values = (pairwise[:n, :n][np.triu_indices(n, 1)]
                               if n >= 2 else np.asarray([], dtype=float))

                row = metric_lists[k]
                row["hits"].append(hit)
                row["reciprocal"].append(reciprocal)
                row["ndcg"].append(dcg / idcg if idcg else 0.0)
                row["precision"].append(len(relevant_ranks) / max(1, min(k, len(train))))
                row["unique_repos"].append(len(repo_counts))
                row["repeat_share"].append(
                    sum(count for count in repo_counts.values() if count > 1) / max(1, len(repos)))
                row["pairwise_similarity"].append(
                    float(np.mean(pair_values)) if pair_values.size else 0.0)
                row["near_duplicate_share"].append(
                    float(np.mean(pair_values >= 0.90)) if pair_values.size else 0.0)
                row["gold_path_recall"].append(
                    len(relevant_ranks) / max(1, relevant_total))

        for k in args.audit_topk:
            row = metric_lists[k]
            recall_at_k = float(np.mean(row["hits"]))
            summary_rows.append({
                "config": config_name,
                "top_k": k,
                "queries": len(validation),
                "hit_rate_at_k": recall_at_k,
                # CWEMap's query-level Recall@K: fraction of queries with >=1 exact-path hit.
                "recall_at_k": recall_at_k,
                # Separate corpus-level fraction of all same-path training references retrieved.
                "gold_path_recall_at_k": float(np.mean(row["gold_path_recall"])),
                "precision_at_k": float(np.mean(row["precision"])),
                "mrr_at_k": float(np.mean(row["reciprocal"])),
                "ndcg_at_k": float(np.mean(row["ndcg"])),
                "mean_unique_repositories": float(np.mean(row["unique_repos"])),
                "mean_repeated_repository_share": float(np.mean(row["repeat_share"])),
                "mean_pairwise_similarity": float(np.mean(row["pairwise_similarity"])),
                "near_duplicate_pair_share_at_0_90": float(np.mean(row["near_duplicate_share"])),
            })

        # Ranking rows are produced after all label-blind retrieval has completed.
        for query in validation:
            for rank, (reference, score) in enumerate(per_query[query.key], 1):
                ranking_rows.append({
                    "config": config_name,
                    "target_key": query.key,
                    "rank": rank,
                    "reference_key": reference.key,
                    "reference_repo": reference.repo,
                    "pvr_score": float(score),
                    "gold_exact_path_match": bool(reference.label == query.label),
                    "same_repository": bool(reference.repo == query.repo),
                })

    # Representation audit is unchanged; it is computed after ranking evaluation.
    representation_rows = []
    representation_totals = collections.Counter()
    for patch in train + validation:
        stats = patch.representation_stats("pvr")
        representation_rows.append({
            "split": patch.split, "patch_key": patch.key, "repo": patch.repo,
            "commit_id": patch.commit_id, "file_count": stats["file_count"],
            "generated_file_count": stats["generated_file_count"],
            "duplicate_phase_body_count": stats["duplicate_phase_body_count"],
            "selected_duplicate_phase_body_count": stats["selected_duplicate_phase_body_count"],
            "raw_duplicate_phase_body_count": stats["raw_duplicate_phase_body_count"],
            "raw_code_tokens": stats["raw_code_tokens"],
            "selected_code_tokens": stats["selected_code_tokens"],
            "raw_codebert_subwords": stats["raw_code_subwords"],
            "selected_codebert_subwords": stats["selected_code_subwords"],
            "phase_subwords": stats["phase_subwords"],
            "token_reduction_fraction": stats["token_reduction_fraction"],
            "subword_reduction_fraction": stats["subword_reduction_fraction"],
        })
        for key in ("file_count", "generated_file_count", "duplicate_phase_body_count",
                    "selected_duplicate_phase_body_count", "raw_duplicate_phase_body_count",
                    "raw_code_tokens", "selected_code_tokens"):
            representation_totals[key] += int(stats[key])
        if stats["raw_code_subwords"] is not None:
            representation_totals["raw_codebert_subwords"] += int(stats["raw_code_subwords"])
            representation_totals["selected_codebert_subwords"] += int(stats["selected_code_subwords"])
    representation_totals["token_reduction_fraction"] = max(
        0.0, 1.0 - representation_totals["selected_code_tokens"] /
        max(1, representation_totals["raw_code_tokens"])
    )
    representation_totals["subword_reduction_fraction"] = (
        max(0.0, 1.0 - representation_totals["selected_codebert_subwords"] /
            max(1, representation_totals["raw_codebert_subwords"]))
        if representation_totals["raw_codebert_subwords"] else None
    )

    json_write(args.out / "sample_manifest.json", {
        "train": [p.key for p in train], "validation": [p.key for p in validation],
        "test": [], "seed": args.seed,
        "sampling": "original TreeVul partitions; one distinct commit with all consistent changed files",
        "test_split_loaded": False,
    })
    json_write(args.out / "pvr_audit.json", {
        "schema_version": RUN_VERSION, "stage": "pvr-audit",
        "train_samples": len(train), "validation_samples": len(validation),
        "test_samples_loaded": 0, "pvr_modes": args.audit_modes,
        "top_k_grid": args.audit_topk, "rrf_k0": args.rrf_k0,
        "pvr_weights_for_legacy_and_phase": list(args.pvr_weights),
        "rrf_view_weights": MultiViewRRFPhaseRetriever.VIEW_WEIGHTS,
        "phase_weights": PhaseAwareRetriever.PHASE_WEIGHTS,
        "retrieval_diversity": args.retrieval_diversity,
        "repo_repeat_penalty": args.repo_repeat_penalty,
        "encoder": args.encoder, "encoder_max_length": args.encoder_max_length,
        "pvr_token_unit": "codebert_subwords" if train and train[0].representation_tokenizer is not None else "lexical_code_tokens",
        "pvr_tokenizer": args.encoder if train and train[0].representation_tokenizer is not None else None,
        "encoder_chunk_overlap": args.encoder_chunk_overlap,
        "encoder_chunk_policy": "all_overlapping_chunks_no_sampling_or_discard",
        "legacy_encoder_max_chunks_per_text_ignored": args.encoder_max_chunks_per_text,
        "encoder_chunk_stats": encoder.chunk_stats,
        "representation_policy": representation_policy_from_args(args),
        "representation_totals": dict(representation_totals),
        "representation_by_patch": representation_rows,
        "summary": summary_rows,
        "pairwise_similarity_definition": "0.5 * character-transition TF-IDF cosine + 0.5 * structural-token TF-IDF cosine; computed from cached training-only normalized sparse vectors",
        "method_note": "All rankings are produced without target CWE labels. Labels are read only after all PVR configurations have completed and checkpointed their rankings.",
        "test_policy": "No test partition was loaded or evaluated in this retrieval audit.",
        "checkpoint_directory": str(checkpoint_dir),
        "checkpoint_format": "JSONL; per-query rankings; resumable with source/split/config signature validation",
    })
    if summary_rows:
        with (args.out / "pvr_audit_summary.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(summary_rows[0]))
            writer.writeheader()
            writer.writerows(summary_rows)
    if ranking_rows:
        with (args.out / "pvr_rankings.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(ranking_rows[0]))
            writer.writeheader()
            writer.writerows(ranking_rows)
    if representation_rows:
        with (args.out / "pvr_representation_summary.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(representation_rows[0]))
            writer.writeheader()
            writer.writerows(representation_rows)

    print("\nCWEMap V4.6 OPTIMIZED PVR VALIDATION AUDIT", flush=True)
    for row in summary_rows:
        print(f"{row['config']:12s} K={row['top_k']:2d} "
              f"Recall@K={row['recall_at_k']:.4f} "
              f"PathRecall={row['gold_path_recall_at_k']:.4f} "
              f"Precision@K={row['precision_at_k']:.4f} "
              f"MRR@K={row['mrr_at_k']:.4f} nDCG={row['ndcg_at_k']:.4f} "
              f"UniqueRepos={row['mean_unique_repositories']:.2f} "
              f"PairSim={row['mean_pairwise_similarity']:.3f}", flush=True)
    print("Saved PVR outputs to:", args.out.resolve(), flush=True)

def main_v46() -> None:
    ap = argparse.ArgumentParser(description="CWEMap V4.6: variable-depth CWE paths with preserved PVR/PGC/TCPEA/NERP pipeline")
    ap.add_argument("--stage", choices=["representation-audit", "pvr-audit", "htr-only", "full"], default="pvr-audit",
                    help="representation-audit checks tokenizer-bounded PVR views using the tokenizer only; pvr-audit evaluates retrieval on validation; htr-only reuses compatible evidence; full runs PVR/PGC/SEA/HTR")
    ap.add_argument("--evidence-source", type=Path, default=None,
                    help="Path to compatible saved results; required for htr-only")
    ap.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    ap.add_argument("--out", type=Path, default=Path("../cwemap_results_v4_6"))
    ap.add_argument("--train-size", type=int, default=350)
    ap.add_argument("--val-size", type=int, default=50)
    ap.add_argument("--test-size", type=int, default=100)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--backend", choices=["deepseek", "openai", "mock"], default="openai")
    ap.add_argument("--model", default=None,
                    help="Model ID; OpenAI defaults to automatic priority selection (o4-mini, then gpt-5-mini); DeepSeek defaults to deepseek-v4-flash")
    ap.add_argument("--encoder", default="/home1/theo/CWEMap/models/codebert-base")
    ap.add_argument("--device", default="cuda:0")
    ap.add_argument("--encoder-max-length", type=int, default=256)
    ap.add_argument("--encoder-chunk-overlap", type=int, default=64)
    ap.add_argument("--encoder-max-chunks-per-text", type=int, default=32,
                    help="Deprecated compatibility option; ignored in V4.6 (all overlapping chunks are processed)")
    ap.add_argument("--pvr-file-token-budget", type=int, default=1024,
                    help="Per-file PVR budget in actual CodeBERT subword tokens")
    ap.add_argument("--pvr-phase-token-budget", type=int, default=4096,
                    help="Per-phase PVR budget in actual CodeBERT subword tokens")
    ap.add_argument("--graph-file-token-budget", type=int, default=2048)
    ap.add_argument("--graph-phase-token-budget", type=int, default=10000)
    ap.add_argument("--generated-phase-token-budget", "--generated-file-token-budget", dest="generated_phase_token_budget", type=int, default=768,
                    help="Generated-file budget per phase: BEFORE=768 and AFTER=768 by default")
    ap.add_argument("--prompt-file-token-budget", type=int, default=600)
    ap.add_argument("--prompt-phase-token-budget", type=int, default=3000)
    ap.add_argument("--generated-min-chars", type=int, default=20000)
    ap.add_argument("--generated-long-line", type=int, default=1000)
    ap.add_argument("--diff-window-tokens", type=int, default=32)
    ap.add_argument("--diff-exact-token-limit", type=int, default=8000,
                    help="Use exact SequenceMatcher only up to this lexical-token count; larger bundles use rolling anchors")
    ap.add_argument("--max-diff-regions", type=int, default=12)
    ap.add_argument("--diff-context-tokens", type=int, default=24)
    ap.add_argument("--taxonomy-json", type=Path, default=None)
    ap.add_argument("--taxonomy-csv", type=Path, default=None,
                    help="Frozen MITRE CWE CSV export; hierarchy is parsed from VIEW ID 1000 ChildOf relations")
    ap.add_argument("--pvr-mode", choices=["legacy", "phase", "rrf"], default="rrf",
                    help="legacy weighted fusion; phase weighted three-phase retrieval; rrf five-view reciprocal-rank fusion")
    ap.add_argument("--retrieval-diversity", type=float, default=0.15,
                    help="MMR redundancy coefficient; applied to three-phase query-conditioned similarity")
    ap.add_argument("--repo-repeat-penalty", type=float, default=0.05,
                    help="Soft query-level penalty for repeated repositories in phase/rrf MMR")
    ap.add_argument("--max-per-repo", type=int, default=0,
                    help="Optional hard repository cap; 0 disables hard capping")
    ap.add_argument("--rrf-k0", type=int, default=60)
    ap.add_argument("--pvr-weights", type=parse_weights, default=(.50,.30,.20,.05,.05))
    ap.add_argument("--audit-topk", type=parse_int_grid, default=[8, 12, 16, 20])
    ap.add_argument("--audit-modes", default="legacy,phase,phase_mmr,rrf,rrf_mmr")
    ap.add_argument("--ast-mode", choices=["auto", "off", "require"], default="auto",
                    help="auto uses optional Tree-sitter scope hints when available; otherwise lexical fallback")
    ap.add_argument("--top-k", type=int, default=16)
    ap.add_argument("--beam", type=int, default=5)
    ap.add_argument("--budget", type=int, default=3000)
    ap.add_argument("--max-mappings", type=int, default=24)
    ap.add_argument("--core-radius", type=int, default=1)
    ap.add_argument("--max-core-nodes", type=int, default=12)
    ap.add_argument("--max-cores", type=int, default=12)
    ap.add_argument("--fragment-nodes", type=int, default=5)
    ap.add_argument("--max-unit-votes", type=int, default=3)
    ap.add_argument("--role-policy", choices=["strict", "soft", "off"], default="soft")
    ap.add_argument("--role-annotations", choices=["on", "off"], default="on",
                    help="on uses cached/provider-generated source-grounded roles; off removes role annotations entirely")
    ap.add_argument("--anchor-policy", choices=["structural", "role_aware"], default="structural",
                    help="structural avoids using model-generated roles to select target evidence units")
    ap.add_argument("--htr-preset", choices=["auto"] + list(HTR_PRESETS), default="auto")
    ap.add_argument("--no-match-policy", choices=["abstain", "pvr_vote"], default="abstain")
    ap.add_argument("--select-backoff", action="store_true",
                    help="Allow validation-only selection of explicit PVR backoff")
    ap.add_argument("--annotation-cache-dir", type=Path, default=None)
    ap.add_argument("--cache-only", action="store_true", help="Forbid paid annotation API calls")
    ap.add_argument("--allow-paid-api", action="store_true",
                    help="Explicitly authorize paid DeepSeek/OpenAI requests during --stage full when cache misses occur")
    ap.add_argument("--prompt-chars", type=int, default=2200)
    ap.add_argument("--save-graphs", action="store_true")
    ap.add_argument("--ablate-roles", action="store_true")
    ap.add_argument("--no-resume", action="store_true")
    args = ap.parse_args()
    if min(args.train_size,args.val_size,args.test_size,args.top_k,args.beam,args.budget,
           args.max_mappings,args.max_core_nodes,args.max_cores,args.fragment_nodes,
           args.max_unit_votes,args.encoder_max_length,args.encoder_max_chunks_per_text,
           args.pvr_file_token_budget,args.pvr_phase_token_budget,args.graph_file_token_budget,
           args.graph_phase_token_budget,args.generated_phase_token_budget,args.prompt_file_token_budget,
           args.prompt_phase_token_budget,args.generated_min_chars,args.generated_long_line,
           args.diff_window_tokens,args.diff_exact_token_limit,args.max_diff_regions) <= 0:
        ap.error("Counts, representation budgets, and encoder limits must be positive")
    if args.diff_window_tokens < 8:
        ap.error("--diff-window-tokens must be >= 8")
    if args.diff_context_tokens < 0:
        ap.error("--diff-context-tokens must be >= 0")
    if args.fragment_nodes < 2:
        ap.error("--fragment-nodes must be >= 2")
    if not 0 <= args.retrieval_diversity <= 1:
        ap.error("--retrieval-diversity must be in [0,1]")
    if args.repo_repeat_penalty < 0 or args.rrf_k0 < 1:
        ap.error("--repo-repeat-penalty must be >= 0 and --rrf-k0 >= 1")
    if args.encoder_chunk_overlap < 0 or args.encoder_chunk_overlap >= args.encoder_max_length - 8:
        ap.error("--encoder-chunk-overlap must be nonnegative and smaller than encoder-max-length - 8")
    if args.stage == "htr-only" and not args.evidence_source:
        ap.error("--stage htr-only requires --evidence-source")
    if args.stage == "htr-only" and args.evidence_source and args.out.resolve() == args.evidence_source.resolve():
        ap.error("--out must differ from --evidence-source (never overwrite the source evidence)")
    if args.stage == "full" and args.pvr_mode == "legacy" and (
            args.retrieval_diversity or args.max_per_repo or args.repo_repeat_penalty):
        ap.error("legacy PVR requires --retrieval-diversity 0 --max-per-repo 0 --repo-repeat-penalty 0")
    if args.stage == "htr-only" and args.ablate_roles:
        ap.error("--ablate-roles requires --stage full (needs fresh graph matching)")
    if args.ablate_roles and args.role_annotations == "off":
        ap.error("--ablate-roles is redundant with --role-annotations off")
    if args.stage == "full" and args.role_annotations == "on" and args.backend in {"deepseek", "openai"} and not args.cache_only and not args.allow_paid_api:
        ap.error(f"{args.backend} annotation calls may incur charges. Use --cache-only or explicitly add --allow-paid-api after reviewing cache coverage.")
    if args.backend == "deepseek" and args.model is None:
        args.model = "deepseek-v4-flash"
    if args.backend == "openai" and args.model is None:
        args.model = "auto"
    if args.stage == "full" and args.role_annotations == "on" and not args.cache_only:
        required_key = "OPENAI_API_KEY" if args.backend == "openai" else "DEEPSEEK_API_KEY" if args.backend == "deepseek" else None
        if required_key and not os.environ.get(required_key):
            ap.error(f"{required_key} is required for live {args.backend} annotation generation")
    if (args.out / "metrics.json").is_file():
        try:
            previous = json.loads((args.out / "metrics.json").read_text(encoding="utf-8"))
            if previous.get("schema_version") != RUN_VERSION:
                ap.error("Output directory contains results from another version; choose a new --out")
        except (OSError, ValueError) as exc:
            ap.error(f"Cannot safely verify existing output directory: {exc}")
    args.out.mkdir(parents=True, exist_ok=True)
    rng_metadata = configure_determinism(args.seed)
    provenance_manifest = write_preflight_manifest(
        args.out, Path(__file__).resolve().parent, args.seed, args.data_dir,
        args.taxonomy_csv or args.taxonomy_json, args.encoder,
        args.evidence_source, args.annotation_cache_dir
    )
    print(f"Reproducibility manifest: {provenance_manifest}", flush=True)
    used = set()
    train = pick_patches(read_rows(args.data_dir / "train_set.json"), "train", args.train_size, args.seed, used)
    val = pick_patches(read_rows(args.data_dir / "validation_set.json"), "validation", args.val_size, args.seed + 1, used)
    representation_policy = representation_policy_from_args(args)
    representation_tokenizer = None
    if args.stage in {"representation-audit", "pvr-audit", "full"}:
        representation_tokenizer = load_codebert_tokenizer(args.encoder)
    configure_patches(train + val, representation_policy,
                      tokenizer=representation_tokenizer,
                      tokenizer_name=args.encoder if representation_tokenizer is not None else "")
    if args.stage == "representation-audit":
        run_representation_audit(args, train, val)
        return
    if args.stage == "pvr-audit":
        args.audit_modes = [x.strip() for x in args.audit_modes.split(",") if x.strip()]
        json_write(args.out / "sample_manifest.json", {
            "train": [p.key for p in train], "validation": [p.key for p in val],
            "test": [], "seed": args.seed,
            "sampling": "one distinct commit with all changed files; conflicting commit labels excluded",
            "test_split_loaded": False,
        })
        run_pvr_audit(args, train, val, tokenizer=representation_tokenizer)
        return
    test = pick_patches(read_rows(args.data_dir / "test_set.json"), "test", args.test_size, args.seed + 2, used)
    configure_patches(test, representation_policy,
                      tokenizer=representation_tokenizer,
                      tokenizer_name=args.encoder if representation_tokenizer is not None else "")
    manifest = {"train": [p.key for p in train], "validation": [p.key for p in val],
                "test": [p.key for p in test], "seed": args.seed,
                "sampling": "original TreeVul partitions; one distinct commit with all changed files; conflicting labels excluded"}
    json_write(args.out / "sample_manifest.json", manifest)
    if args.taxonomy_json and args.taxonomy_csv:
        raise ValueError("Specify only one of --taxonomy-json or --taxonomy-csv")
    taxonomy = Taxonomy(train, taxonomy_json=args.taxonomy_json, taxonomy_csv=args.taxonomy_csv)
    if taxonomy.source == "training_path_proxy":
        print("WARNING: HTR uses a TRAIN-PATH taxonomy proxy, not an independently frozen MITRE taxonomy.",flush=True)
    set_role_policy(args.role_policy)
    source_digest = (hashlib.sha256(args.taxonomy_csv.read_bytes()).hexdigest() if args.taxonomy_csv else
                     hashlib.sha256(args.taxonomy_json.read_bytes()).hexdigest() if args.taxonomy_json else None)
    run_meta = {"schema_version": RUN_VERSION,
                "implementation_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "upstream_production_source_sha256": UPSTREAM_PRODUCTION_SOURCE_SHA256,
                "reproducible_package_version": REPRODUCIBLE_PACKAGE_VERSION,
                "reproducibility_manifest": str(provenance_manifest.name),
                "rng_metadata": rng_metadata,
                "stage": args.stage,
                "encoder": args.encoder if args.stage == "full" else "not_used_saved_evidence",
                "backend": args.backend if args.stage == "full" and args.role_annotations == "on" else "not_used",
                "model": args.model if args.stage == "full" and args.role_annotations == "on" else "not_used",
                "samples": {k: len(v) for k,v in [("train",train),("validation",val),("test",test)]},
                "pvr_mode": args.pvr_mode if args.stage == "full" else "inherited_saved_evidence",
                "retrieval_diversity": args.retrieval_diversity if args.stage == "full" else None,
                "repo_repeat_penalty": args.repo_repeat_penalty if args.stage == "full" else None,
                "rrf_k0": args.rrf_k0 if args.stage == "full" else None,
                "rrf_view_weights": MultiViewRRFPhaseRetriever.VIEW_WEIGHTS if args.stage == "full" and args.pvr_mode == "rrf" else None,
                "pvr_weights": list(args.pvr_weights), "top_k": args.top_k,
                "patch_representation": "commit-level multi-file diff aggregation with CodeBERT-subword-bounded V4.3.3-compatible PVR views",
                "nerp_scoring": "local_hard_negative_contrastive_node_edge_v4.4",
                "nerp_contrastive_temperature": 0.10,
                "nerp_role_weight": 0.05,
                "htr_validation_objective": "0.40*macro_f1+0.30*weighted_f1+0.20*exact_path_accuracy+0.10*PF",
                "representation_policy": representation_policy,
                "pvr_token_unit": "codebert_subwords" if representation_tokenizer is not None else "lexical_code_tokens",
                "pvr_tokenizer": args.encoder if representation_tokenizer is not None else None,
                "ast_mode": args.ast_mode if args.stage == "full" else "inherited_saved_evidence",
                "encoder_max_length": args.encoder_max_length if args.stage == "full" else None,
                "encoder_chunk_overlap": args.encoder_chunk_overlap if args.stage == "full" else None,
                "encoder_chunk_policy": "all_overlapping_chunks_no_sampling_or_discard",
                "legacy_encoder_max_chunks_per_text_ignored": args.encoder_max_chunks_per_text if args.stage == "full" else None,
                "role_policy": args.role_policy if args.stage == "full" else "inherited_saved_evidence",
                "role_annotations": args.role_annotations if args.stage == "full" else "inherited_saved_evidence",
                "anchor_policy": args.anchor_policy if args.stage == "full" else "inherited_saved_evidence",
                "max_unit_votes": args.max_unit_votes if args.stage == "full" else 1,
                "taxonomy_source": taxonomy.source,
                "taxonomy_digest": source_digest,
                "beam": args.beam,
                "htr_preset_selection": args.htr_preset,
                "no_match_policy": args.no_match_policy,
                "select_backoff": args.select_backoff,
                "note": "test labels are only accessed after frozen validation HTR strategy selection",
                "taxonomy_training_path_audit": getattr(taxonomy, "training_path_audit", {}),
                "taxonomy_official_edge_count": getattr(taxonomy, "official_edge_count", 0),
                "taxonomy_training_augmented_edge_count": getattr(taxonomy, "training_augmented_edge_count", 0),
                "taxonomy_training_augmented_node_count": getattr(taxonomy, "training_augmented_node_count", 0)}
    taxonomy_audit_artifact = {
        "taxonomy_source": taxonomy.source,
        "original_taxonomy_sha256": source_digest,
        "official_edges": getattr(taxonomy, "official_edges", []),
        "training_augmented_edges": getattr(taxonomy, "augmented_edges", []),
        "training_augmented_nodes": getattr(taxonomy, "augmented_nodes", []),
        "training_path_audit": getattr(taxonomy, "training_path_audit", {}),
    }
    json_write(args.out / "taxonomy_augmentation_audit.json", taxonomy_audit_artifact)
    json_write(args.out / "taxonomy_option_b_augmented.json", {
        "source": taxonomy.source,
        "children": taxonomy.children,
        "edge_provenance": {
            "official_edges": getattr(taxonomy, "official_edges", []),
            "training_augmented_edges": getattr(taxonomy, "augmented_edges", []),
        },
        "training_augmented_nodes": getattr(taxonomy, "augmented_nodes", []),
    })
    if args.backend == "mock" and args.role_annotations == "on":
        print("WARNING MOCK mode: not research-quality model results",flush=True)
    if args.stage == "htr-only":
        val_records = _read_saved_evidence(args.evidence_source,"validation",val,train)
        # Test evidence is loaded only after validation strategy selection below.
        # Write copies for independent results and provenance. Never overwrite source.
        json_write(args.out / "validation_evidence.json", {"source": str(args.evidence_source), "items": val_records})
        run_meta["evidence_source"] = str(args.evidence_source.resolve())
        run_meta["evidence_source_fingerprint"] = json.loads((args.evidence_source/"test_evidence.json").read_text())["fingerprint"]
        cache_hits = 0
        extractor_calls = 0
    else:
        encoder = FrozenEncoder(args.encoder, args.device,
                                max_length=args.encoder_max_length,
                                chunk_overlap=args.encoder_chunk_overlap,
                                max_chunks_per_text=args.encoder_max_chunks_per_text,
                                tokenizer=representation_tokenizer)
        retriever = create_retriever(train, val + test, encoder, args.pvr_mode,
                                     args.retrieval_diversity, args.max_per_repo,
                                     repo_repeat_penalty=args.repo_repeat_penalty,
                                     rrf_k0=args.rrf_k0)
        effective_cache_dir = args.annotation_cache_dir or args.out/"graph_cache"
        # OpenAI's final model-specific directory is assigned after account-scoped
        # model resolution below. DeepSeek retains its historical cache path.
        if args.role_annotations == "off":
            class _NoRoleExtractor:
                calls = 0
                cached = 0
                @staticmethod
                def extract(_patch):
                    return {"annotations": []}
            extractor = _NoRoleExtractor()
        else:
            extractor = Extractor(args.backend,args.model,effective_cache_dir,
                                  args.prompt_chars,cache_only=args.cache_only)
            if args.backend == "openai":
                args.model = extractor.model
                safe_model = re.sub(r"[^A-Za-z0-9_.-]+", "_", extractor.model)
                effective_cache_dir = (args.annotation_cache_dir or args.out/"graph_cache") / "openai" / safe_model
                effective_cache_dir.mkdir(parents=True, exist_ok=True)
                extractor.cache = effective_cache_dir
                run_meta.update({"model": extractor.model,
                                 "model_selection": extractor.model_selection,
                                 "annotation_cache_schema": OPENAI_CACHE_SCHEMA_VERSION})
        run_meta.update({"annotation_cache_dir":str(effective_cache_dir) if args.role_annotations == "on" else None,
                         "cache_only":args.cache_only, "budget":args.budget,
                         "max_mappings":args.max_mappings, "max_cores":args.max_cores,
                         "fragment_nodes":args.fragment_nodes,
                         "core_radius":args.core_radius,"max_core_nodes":args.max_core_nodes,
                         "prompt_chars":args.prompt_chars})
        sample_digest = sha(json.dumps([
            (p.key, [(f.get("file_name"), sha(f.get("before", "")), sha(f.get("after", "")))
                     for f in p.file_records()]) for p in train + val + test
        ], sort_keys=True))
        fingerprint = sha(json.dumps([run_meta,sample_digest],sort_keys=True))
        train_by_key = {p.key:p for p in train}

        def make_evidence(patches: List[Patch], split: str) -> Dict[str,dict]:
            file = args.out / f"{split}_evidence.json"
            items = {}
            if file.is_file() and not args.no_resume:
                saved = json.loads(file.read_text(encoding="utf-8"))
                if saved.get("fingerprint") == fingerprint and isinstance(saved.get("items"),dict):
                    items = saved["items"]
                    print(f"Resuming {split}: {len(items)} compatible evidence records",flush=True)
            for i,p in enumerate(patches,1):
                if p.key in items:
                    print(f"[{split} {i}/{len(patches)}] saved {p.commit_id[:12]}",flush=True)
                    continue
                retrieved = retriever.rank(p,args.pvr_weights,args.top_k)
                z,logs,diag = align_target_v4(p,retrieved,extractor,encoder,args.budget,
                            args.max_core_nodes,args.core_radius,args.max_mappings,
                            graph_dir=(args.out/"graphs"/split if args.save_graphs else None),
                            max_cores=args.max_cores,fragment_nodes=args.fragment_nodes,
                            max_unit_votes=args.max_unit_votes,
                            anchor_policy=args.anchor_policy, ast_mode=args.ast_mode)
                # CWE paths attached ONLY after label-independent TCPEA -> NERP.
                for item in z:
                    item["path"] = list(train_by_key[item["reference"]].label)
                items[p.key] = {"z":z, "diagnostics":logs,"target_diagnostics":diag,
                                "retrieved":[{"reference":r.key,"pvr_score":float(s)} for r,s in retrieved]}
                json_write(file,{"fingerprint":fingerprint,"meta":run_meta,"items":items})
                print(f"[{split} {i}/{len(patches)}] {p.commit_id[:12]} matched={len(z)} "
                      f"units={diag['evidence_units']} API={extractor.calls} cached={extractor.cached}",flush=True)
            json_write(file,{"fingerprint":fingerprint,"meta":run_meta,"items":items})
            return items

        val_records = make_evidence(val,"validation")
        cache_hits = extractor.cached
        extractor_calls = extractor.calls
    references = _reference_paths(train)
    selected, grid = _validation_selection(args,val,val_records,taxonomy,references)
    if args.stage == "htr-only":
        test_records = _read_saved_evidence(args.evidence_source,"test",test,train)
        json_write(args.out / "test_evidence.json", {"source": str(args.evidence_source), "items": test_records})
    if args.stage == "full":
        test_records = make_evidence(test,"test")
        if args.ablate_roles:
            roleless_path = args.out/"test_no_roles_evidence.json"
            if roleless_path.is_file() and not args.no_resume:
                roleless_map = json.loads(roleless_path.read_text(encoding="utf-8"))
                if not all(p.key in roleless_map for p in test):
                    roleless_map = {}
            else:
                roleless_map = {}
            no_role_extractor = type("NoRoleExtractor",(),{"extract":lambda self,p:{"annotations":[]}})()
            old_policy = MATCH_ROLE_POLICY
            set_role_policy("off")
            for i,p in enumerate(test,1):
                if p.key in roleless_map:
                    continue
                retrieved = retriever.rank(p,args.pvr_weights,args.top_k)
                z,logs,diag = align_target_v4(p,retrieved,no_role_extractor,encoder,args.budget,
                           args.max_core_nodes,args.core_radius,args.max_mappings,
                           max_cores=args.max_cores,fragment_nodes=args.fragment_nodes,
                           max_unit_votes=args.max_unit_votes,
                           anchor_policy=args.anchor_policy, ast_mode=args.ast_mode)
                for e in z:
                    e["path"] = list(train_by_key[e["reference"]].label)
                roleless_map[p.key] = {"z":z, "diagnostics":logs,
                                        "target_diagnostics":diag,
                                        "retrieved":[{"reference":r.key,"pvr_score":float(s)} for r,s in retrieved]}
                json_write(roleless_path,roleless_map)
                print(f"[no-role {i}/{len(test)}] matched={len(z)}",flush=True)
            set_role_policy(old_policy)
        cache_hits = extractor.cached
        extractor_calls = extractor.calls
    _save_results_v4(args,train,val,test,val_records,test_records,selected,grid,
                     taxonomy,run_meta,extractor_calls,cache_hits,
                     {"input_tokens": getattr(extractor, "input_tokens", 0),
                      "output_tokens": getattr(extractor, "output_tokens", 0),
                      "total_tokens": getattr(extractor, "total_tokens", 0)})


if __name__ == "__main__":
    try:
        main_v46()
    except (OSError,RuntimeError,ValueError,AssertionError,KeyError) as err:
        print(f"\nCWEMap V4.6 failed: {err}",file=sys.stderr)
        sys.exit(2)

# CWEMap pipeline methodology (v0.5.1)

This document describes `cwemap_pipeline.py`, not the preserved V4.6.1 production engine.

## Pipeline

**PVR → PGC → SEA (TCPEA → NERP) → HTR → Confidence Estimation**

## PVR

PVR combines frozen-encoder semantic similarity, token-level removed/added diff-hunk similarity, lexical code-structural similarity derived from API/security/control cues, reference completeness and a corpus-level redundancy penalty. Vectorizers and redundancy statistics are fitted on training references only. Coefficients are selected on validation by exact-reference-path Recall@K, then MRR.

The structural feature representation is lexical and diff-derived. It is not a complete AST, CFG or PDG and should not be described as one.

## PGC

PGC extracts security-relevant BEFORE, DELTA and AFTER triples with observed/inferred provenance. It materializes phase-specific nodes and directed intra-phase edges, plus supported cross-phase correspondence (`corr`) and dependency (`dep`) edges. CWE/CVE identifiers and candidate CWE paths are excluded from the extraction input. Unsupported relationships and placeholder nodes are not introduced.

## SEA: TCPEA and NERP

TCPEA extracts the target security core using seed types and a bounded incoming/outgoing dependency neighborhood. It applies phase/type/edge-signature feasibility checks, degree-capacity pruning and bounded VF2-style backtracking against each complete reference graph. Node mappings are injective; target edge instances map injectively to compatible directed reference edge instances. Provenance is preserved but not a hard compatibility constraint.

NERP scores every complete mapping discovered within the per-reference node-assignment budget using the unweighted sum of node and edge cosine similarities. The best mapping is retained for each reference. Reference CWE paths are not used by TCPEA or NERP.

## HTR

HTR uses the fixed SEA evidence list and training-reference CWE paths to score evidence-supported candidate prefixes under the frozen official View-1000 hierarchy. The implementation's explicit normalization of `S_NERP`, `Cov` and `Align` is specified in `docs/PIPELINE_ALIGNMENT.md`. Candidate generation enforces taxonomy validity. Beam width and scoring weights are selected using validation only.

## Confidence

Confidence is computed once after HTR. Four normalized signals are combined with nonnegative validation-selected weights. The score is an uncalibrated evidence estimate, not a probability. The normalization and validation Brier objective are documented in `docs/PIPELINE_ALIGNMENT.md`; these details should also be stated in the paper or appendix.

## Component ablations

A separate script runs the three Section 4.5 variants. PGC is kept unchanged. W/O PVR uses semantic-only retrieval; W/O SEA removes TCPEA and NERP and uses PVR-score-weighted historical path evidence without coverage/alignment terms; W/O HTR uses flat NERP-weighted path voting.

## Taxonomy

The CWEMap pipeline uses the supplied official frozen MITRE CWE View-1000 CSV with no training-path augmentation. The production V4.6.1 engine retains its historical Option B behavior; do not mix the two taxonomy policies or their outputs.

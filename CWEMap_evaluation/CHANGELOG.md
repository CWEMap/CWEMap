# Changelog

## 0.5.1-reproducible (2026-12-10)

- Preserved the V4.6.1 production implementation in `cwemap_approach.py` byte-for-byte.
- Added the separate `cwemap_pipeline.py` research pipeline: PVR → PGC → SEA (TCPEA + NERP) → HTR → confidence estimation.
- Implemented token-level removed/added diff-hunk retrieval features and lexical program-structure features for PVR.
- Added phase-aware triple extraction, directed graph materialization, cross-phase correspondence/dependency edges, bounded structural matching, NERP scoring, taxonomy-constrained HTR, and validation-selected confidence weights.
- Enforced project-disjoint splits and validation/test commit-SHA exclusion from the training retrieval corpus.
- Added the independent `cwemap_component_ablation.py` runner for W/O PVR, W/O SEA, and W/O HTR; PGC remains fixed.
- Standardized filenames, imports, source fingerprints, scripts, configurations, tests, documentation links, and CI commands around `cwemap_pipeline.py`.
- Added compatibility reading for triple caches created under the previous module/schema namespace; newly generated cache entries use the CWEMap pipeline schema identifier.
- Added synthetic integration and regression tests. No full dataset experiment or numerical reproduction of the paper's reported results is claimed.

## 0.5.0 (2026-12-07)

- Preserved the V4.6.1 production engine and introduced a separate research execution profile.
- Added provider-aware structured BEFORE/DELTA/AFTER triple extraction for DeepSeek, OpenAI, and Gemini.
- Added triple-derived directed multigraph materialization, correspondence/dependency edges, bounded semantic VF2-style matching, cosine node/edge NERP, taxonomy-constrained HTR scoring, and confidence estimation.
- Added validation-only configuration selection, separate component-ablation experiments, per-patch timing/token accounting, evidence serialization, and paired-bootstrap utilities.
- Added synthetic tests and methodology/reproducibility documentation.

# Paper-to-pipeline alignment — CWEMap v0.5.1

## Authority and version boundary

The algorithmic reference is the uploaded paper **Fine-Grained CWE Classification of Security Patches through Cross-Patch Evidence Matching**, especially Sections 3 and 4. The package has two deliberately separate engines:

- `cwemap_approach.py`: preserved V4.6.1 production implementation. It is not rewritten by this release and retains its historical production behavior, including Option B taxonomy augmentation.
- `cwemap_pipeline.py`: strict CWEMap-pipeline implementation for the paper's PVR → PGC → SEA (TCPEA + NERP) → HTR → confidence workflow.
- `cwemap_component_ablation.py`: separate runner for the three Section 4.5 leave-one-component-out experiments. Ablations are not run implicitly by the full-pipeline script.

Do not mix outputs, caches, or metrics from the production engine and CWEMap pipeline.

## Component mapping

| Paper component | v0.5.1 implementation | Alignment notes |
|---|---|---|
| PVR, Eq. (1) | `CWEMapRetriever` | Frozen semantic encoder; token-level TF-IDF over removed/added diff-hunk text; localized lexical program-graph features for APIs, security operations and control cues; completeness and training-corpus redundancy terms. Vectorizers fit on training only. |
| PGC, Prompt 1 and Eqs. (3)–(6) | `TripleExtractor`, `materialize_triple_graph` | BEFORE/DELTA/AFTER triples; observed/inferred provenance; phase-specific nodes; intra-phase edges; explicit `corr`/`dep` edges; stable scope-qualified entity IDs; no placeholder nodes. |
| TCPEA, Algorithm 1 | `security_core`, `_phase_signature`, `bounded_semantic_vf2`, `run_sea` | Target security core; dependency-only directed neighborhood expansion; complete reference graph; phase/type and degree-capacity pruning; directed non-induced injective node/edge mapping; relation cosine threshold; per-reference node-assignment budget. All mappings found before budget exhaustion are retained. |
| NERP, Eq. (7) | `nerp_score`, `run_sea` | Unweighted sum of mapped-node and mapped-edge cosine similarities. Every mapping discovered within budget is scored; the best mapping is retained per reference. |
| HTR, Eq. (8) | `htr_decode`, `tune_htr` | Candidate-conditioned evidence support; frozen taxonomy validity during beam expansion; validation-only selection of beam width and weights. |
| Confidence, Eq. (9) | `_confidence_signals`, `tune_confidence_weights` | Four post-prediction signals; validation-selected nonnegative weights; uncalibrated evidence-based score, not a probability. |
| RQ2, Section 4.5 | `cwemap_component_ablation.py` | W/O PVR, W/O SEA and W/O HTR are separate runs. PGC is retained unchanged in all variants. |

## Important implementation details

### PVR

- `Sim_sem` uses the frozen CodeBERT encoder.
- `Sim_patch` uses token-level unigram/bigram TF-IDF on per-file removed/added patch text with explicit diff-hunk markers. This replaces the earlier character n-gram approximation.
- `Sim_code` uses lexical program-graph node/edge features, including API calls, security-sensitive identifiers/operations and control-related relations such as `guards`, plus localized method-context cues. It is a bounded lexical approximation, not a complete CFG/PDG.
- `Q(e)` measures the availability of vulnerable code, patched code, patch changes and localized method context.
- `Red(e)` is the maximum repair-transition similarity to another training reference, with self-similarity excluded.
- PVR coefficients are selected on validation by exact-reference-path Recall@K, with MRR as the tie-breaker. The paper says coefficients are validation-tuned but does not specify this objective; include it in the paper or appendix for exact reproducibility.

### PGC

- CWE/CVE identifiers, issue URLs and target labels are scrubbed from LLM extraction inputs.
- Entity identifiers are requested with file and enclosing scope qualification when available.
- Correspondence edges connect same-entity nodes across phases; dependency edges connect distinct entities only when supported by supplied context. Automatic identity edges require file/method/object-qualified identifiers; bare names are not treated as sufficient identity evidence.
- Provenance is retained but is not a hard TCPEA matching constraint.
- A malformed cross-phase edge whose endpoint is absent from its phase triples fails validation rather than being silently dropped.

### TCPEA

- The target core is seeded by untrusted/data inputs, validation checks, security-sensitive operations and control predicates.
- Expansion follows supported incoming/outgoing data/control-dependency edges up to `core_depth`; the resulting induced subgraph retains all original edges among selected nodes.
- The complete reference graph is searched, not a separately cropped reference core.
- The phase signature compares phase/type node counts, intra-phase edge-instance counts and directed cross-phase edge-instance counts by category.
- The search budget counts attempted node assignments per reference. There is no independent 24-mapping cap. If the budget is exhausted, all complete mappings found before exhaustion remain available to NERP and the diagnostic status records the truncation.

### HTR score operationalization

The paper defines `S_NERP`, `Cov` and `Align` conceptually but does not provide their exact normalization. v0.5.1 uses these explicit bounded definitions:

- Reference relevance weights are a softmax over the fixed NERP scores for the current target.
- `S_NERP(P; Z)` is the total normalized relevance mass of references whose historical CWE paths support candidate prefix `P`.
- `Cov(P; Z, G_core)` is the NERP-weighted mean fraction of target-available phases represented in the supporting correspondences.
- `Align(P; Z)` is the fraction of retained correspondence records whose associated historical CWE paths support candidate prefix `P`.
- Taxonomy validity is a candidate-generation constraint, not an additional score term.

These definitions implement the paper's candidate-conditioned support, phase coverage and mapping/path consistency descriptions. Because the paper does not specify these exact equations, the corresponding definitions should be added to the paper or supplementary material before claiming equation-level reproducibility.

### Confidence operationalization

The paper identifies four normalized signals and says their weights are selected on validation, but it does not specify the normalization functions or selection objective. v0.5.1 uses:

1. Selected HTR score (already bounded to `[0,1]` by the normalized HTR terms).
2. Best-minus-second candidate score margin, clipped to `[0,1]` (set to 1 when there is no second candidate).
3. Number of the three phases (before, repair/DELTA, after) represented in the selected candidate's supporting correspondences, divided by three.
4. Unweighted fraction of retained references whose historical path shares the selected path prefix at the selected path's predicted depth (up to the configured maximum depth).

The four nonnegative weights sum to one and are selected on validation by minimum Brier score against exact-path correctness, using a 0.1-spaced simplex grid. The resulting confidence remains an **uncalibrated evidence-based score**; Brier-based weight selection does not make it a calibrated probability. Add these exact definitions to the paper or appendix.

## Dataset and leakage controls

- Project-disjointness is mandatory and checked on complete raw split files as well as selected commit samples.
- Validation and test commit SHAs are removed from the training retrieval corpus. Validation/test SHA overlap or a commit SHA assigned to multiple repositories within a split fails closed.
- The target CWE label is not passed to PVR, PGC, TCPEA or NERP. Validation labels are used only for validation-based parameter selection. Test labels are used only by the final evaluator.
- The official frozen MITRE CWE View-1000 CSV is used without training-path augmentation in the CWEMap pipeline. Selected labels absent from this frozen hierarchy fail validation rather than silently changing the taxonomy.

## Separate component ablations

Run `cwemap_component_ablation.py` only after a completed v0.5.1 full-pipeline run. It verifies the full-run source, data, taxonomy, encoder and split fingerprints before reusing its protocol.

| Variant | Exact change | Retained components |
|---|---|---|
| W/O PVR | Replace PVR ranking with semantic-similarity-only retrieval over the same training corpus and top-k budget. | PGC, TCPEA, NERP, HTR, confidence. |
| W/O SEA | Disable TCPEA and NERP. HTR receives the actual PVR scores and associated historical paths; phase coverage and structural-alignment terms are disabled. | PVR, PGC, HTR, confidence. |
| W/O HTR | Replace taxonomy-constrained beam decoding with flat NERP-weighted voting over historical CWE paths. | PVR, PGC, TCPEA, NERP. |

PGC and its extraction prompt/schema remain fixed across all variants. HTR and confidence settings are selected independently on the validation partition for each variant where applicable. Test labels are used only for final metrics.

## Reproduction boundary

The package does not include the TreeVul/PrimeVul source datasets, frozen MITRE taxonomy export, pinned CodeBERT checkpoint, complete triple caches, or baseline prediction files. Unit tests validate software behavior, not the paper's reported F1/MCC/PF values. RQ1 baseline predictions and the RQ3 Few-shot baseline must be supplied from separately executed baseline implementations; this package does not claim to reproduce them automatically.

## Commands

Full pipeline:

```bash
bash scripts/run_cwemap_pipeline.sh
```

Separate component ablations after the full run:

```bash
bash scripts/run_component_ablation.sh
```

Use a new output directory for each run. Cache-only is the default; live API generation requires `ALLOW_API=1`.

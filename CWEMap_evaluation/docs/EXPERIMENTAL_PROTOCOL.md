# Experimental protocol — CWEMap pipeline profile v0.5.1

1. Freeze the three dataset split files, official MITRE CWE View-1000 CSV, pinned CodeBERT snapshot, exact LLM provider/model, triple cache and run configuration.
2. Confirm the split files are project-disjoint. The full runner checks complete raw partitions and selected commit samples.
3. The runner excludes validation/test commit SHAs from the training retrieval corpus and fails on validation/test SHA overlap or ambiguous SHA-to-repository mappings.
4. Use the TreeVul commit counts from paper Table 2 by default: 5,233 train / 654 validation / 654 test. For PrimeVul, use the vulnerable, valid-CWE-path commit counts: 5,574 / 699 / 695. PrimeVul benign instances are not CWE-path classification targets.
5. Run the full pipeline in cache-only mode first. Missing triple cache entries fail closed. Authorize live model calls only with `ALLOW_API=1` and the appropriate provider key.
6. PVR coefficients, HTR beam/weights and confidence weights are selected on validation only. Test labels are not used for model, retrieval, decoding or confidence tuning.
7. Run component ablations separately after the full pipeline. The ablation runner verifies that dataset, taxonomy, encoder, source fingerprints and ordered split keys match the full run. PGC remains fixed across variants.
8. Retain `run_config.json`, dataset/project/SHA audits, taxonomy provenance, predictions, evidence mappings, diagnostics, metrics, cache provenance and `manifest.json`.
9. Independently recompute metrics from saved predictions and compare them with the run outputs.
10. For RQ1 and RQ3, provide prediction artifacts from the evaluated baseline implementations and Few-shot baselines. This package does not generate TreeVul, VPFinder, VulRead or Few-shot predictions.

## Commands

```bash
# Full pipeline
bash scripts/run_cwemap_pipeline.sh

# Component ablation (after a successful full run)
bash scripts/run_component_ablation.sh

# Software regression tests
python -m unittest discover -s tests -v
```

The package's synthetic tests do not reproduce the reported paper metrics. A full experiment requires the original data, taxonomy export, pinned encoder, model cache and baseline outputs. Cache-only latency is replay latency, not LLM-generation latency; measure RQ4 generation-inclusive timing in a separately authorized live run with a controlled cache. Unique cache-generation tokens are accounted once per artifact and kept separate from live API tokens.

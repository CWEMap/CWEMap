# Release checklist — v0.5.1 CWEMap pipeline profile

- [ ] Confirm the preserved production engine SHA-256 against the source archive.
- [ ] Pin Python, PyTorch, CUDA/cuDNN, Transformers, tokenizer, CodeBERT checkpoint and Tree-sitter package versions.
- [ ] Freeze and checksum train/validation/test files and the official MITRE View-1000 taxonomy CSV.
- [ ] Verify raw project-disjointness and commit-SHA leakage audits.
- [ ] Run `python -m unittest discover -s tests -v` in the target environment.
- [ ] Run both full-pipeline and component-ablation CLI help checks.
- [ ] Run the full CWEMap pipeline in cache-only mode first.
- [ ] Review `taxonomy_path_validation.json`, `project_split_audit.json`, `commit_sha_filter_audit.json`, TCPEA diagnostics and confidence tuning artifacts.
- [ ] Authorize paid API calls explicitly, if required.
- [ ] Complete the separate W/O PVR, W/O SEA and W/O HTR runs using the same data/taxonomy/encoder/split fingerprints.
- [ ] Independently recompute metrics from saved predictions.
- [ ] Supply independently generated RQ1 baseline and RQ3 Few-shot prediction artifacts.
- [ ] Add the HTR and confidence operational definitions from `docs/PIPELINE_ALIGNMENT.md` to the paper or supplement.
- [ ] Hash and archive all outputs, caches, manifests and environment lock files.
- [ ] Confirm no API key, private dataset, taxonomy export or private cache is included in the release archive.

## Preserved production engine

- [ ] Confirm `cwemap_approach.py` remains byte-for-byte unchanged from the v0.5.0 production source.
- [ ] Do not combine Option B production-engine outputs with strict CWEMap-pipeline outputs.

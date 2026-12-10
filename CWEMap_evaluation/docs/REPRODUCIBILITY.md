# Reproducibility

The repository preserves the V4.6.1 production engine and supplies a separate strict CWEMap pipeline. Both profiles record Python/platform/package details, source fingerprints, dataset split hashes, taxonomy and encoder fingerprints, predictions, metrics, cache provenance and SHA-256 manifests. The CWEMap pipeline runner additionally records raw project-disjointness and commit-SHA leakage audits, frozen taxonomy path validation, TCPEA search diagnostics and validation-selected HTR/confidence settings.

`PYTHONHASHSEED` affects newly started interpreters, so set it in the shell before Python starts. `CUBLAS_WORKSPACE_CONFIG` is also exported by the run scripts before process launch. The engine seeds Python, NumPy and available PyTorch RNGs and records cuDNN settings. Deterministic bitwise equality is not guaranteed across different GPU architectures, CUDA/cuDNN versions, kernels or dependency builds.

The CWEMap pipeline and V4.6.1 production engine use separate taxonomy policies and cache layouts. Do not mix their outputs. The component-ablation runner verifies source, data, taxonomy, encoder and ordered split fingerprints against the full CWEMap pipeline run before executing W/O PVR, W/O SEA and W/O HTR.

The generated manifest is provenance evidence, not a scientific-validity certificate. A full reproducibility claim requires rerunning the complete experiment with the same frozen inputs and comparing predictions/metrics within a predeclared tolerance. The supplied synthetic tests validate code paths but do not reproduce the paper's reported metrics.

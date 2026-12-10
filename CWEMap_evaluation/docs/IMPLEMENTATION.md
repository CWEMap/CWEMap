# Implementation and source authority

`cwemap_approach.py` is the preserved supplied V4.6.1 production implementation. Its source is not modified by v0.5.1.

`cwemap_pipeline.py` is a separate implementation of the uploaded paper's PVR → PGC → SEA → HTR → confidence pipeline. It uses the frozen official View-1000 taxonomy without training-path augmentation and has its own triple-cache schema. Do not use production-engine prediction/evidence caches with this engine.

`cwemap_component_ablation.py` is a separate Section 4.5 runner. It verifies the full-run protocol fingerprints and runs W/O PVR, W/O SEA and W/O HTR in separate output subdirectories. PGC remains fixed.

The paper does not fully specify the normalization equations for HTR's `S_NERP`, `Cov` and `Align`, the normalization of the four confidence signals, or the validation objective for selecting confidence weights. v0.5.1 makes these choices explicit and records them in run metadata and `docs/PIPELINE_ALIGNMENT.md`. These operational details should be added to the paper or supplementary material before claiming exact equation-level reproducibility.

The test suite provides synthetic unit and regression checks. Passing it does not establish that the reported empirical results have been reproduced on the original data, taxonomy, encoder checkpoint, LLM outputs and baseline implementations.

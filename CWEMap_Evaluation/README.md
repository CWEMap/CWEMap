# CWEMap Replication Package

CWEMap source code and experiment launchers for the manuscript-oriented PVR → PGC → SEA → HTR pipeline, including the preserved V4.6.1 implementation and component ablations.

## Requirements

- Linux server
- Python 3.12
- PyTorch 2.x and a compatible CUDA installation for GPU execution
- Prepared TreeVul or PrimeVul split files
- Frozen MITRE CWE View-1000 taxonomy CSV
- Pinned local CodeBERT encoder snapshot
- Provider/model-specific PGC annotation cache, or explicitly authorized live API access

## Install

```bash
conda env create -f environment.yml
conda activate cwemap-reproducible
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Required environment variables

```bash
export DATA_DIR=/path/to/prepared_dataset
export TAXONOMY_CSV=/path/to/cwe_view_1000.csv
export ENCODER=/path/to/codebert_snapshot
export ANNOTATION_CACHE=/path/to/cwemap_cache
export BACKEND=deepseek
export MODEL=YOUR_EXACT_MODEL_ID
```

`DATA_DIR` must contain `train_set.json`, `validation_set.json`, and `test_set.json`. The pipeline groups multiple file/function records by `(repo, commit_id)` and uses one consistent CWE path per commit.

The matching variable names are provided in `.env.example`. Copy it to `.env`, edit the paths and selected provider/model, and export the variables in your shell before launching an experiment. Keep `.env` private; it is excluded by `.gitignore`.

Inspect the split files before running:

```bash
python tools/inspect_split_sizes.py "$DATA_DIR"
```

## Run experiments

TreeVul:

```bash
RUN_ID=treevul_full_01 bash experiments/treevul/run.sh
```

PrimeVul:

```bash
export DATA_DIR=/path/to/primevul
RUN_ID=primevul_full_01 bash experiments/primevul/run.sh
```

Component ablations (after the corresponding full run):

```bash
export BASE_RUN_DIR=/path/to/results/TreeVul/treevul_full_01
RUN_ID=treevul_ablation_01 bash experiments/ablations/run_treevul.sh
```

Backbone matrix:

```bash
RUN_ID=treevul_backbones_01 bash experiments/backbone_matrix/run.sh
```

Cache-only execution is the default. Live PGC annotation generation requires `ALLOW_API=1` and the matching provider API key.

## Generated outputs

Experiment outputs, logs, caches, datasets, and model checkpoints are generated or supplied locally and are intentionally excluded from this source repository. Run artifacts are written beneath `results/`.

## License

This source package does not assign a license. Before public release, add the license selected by the code's copyright holders. Without a license, the default copyright restrictions remain in effect.

## Main entry points

- `cwemap_pipeline.py` — manuscript-oriented research pipeline.
- `cwemap_component_ablation.py` — component ablation runner.
- `cwemap_approach.py` — preserved V4.6.1 implementation.
- `tools/` — split inspection, preflight, metric recomputation, checksums, and verification utilities.
- `experiments/` — dataset-specific experiment launchers.

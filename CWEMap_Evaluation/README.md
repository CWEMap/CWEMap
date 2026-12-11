# CWEMap Replication Package

CWEMap source code and experiment pipeline.

## Requirements

- Linux server
- Python 3.12
- PyTorch 2.x and a compatible CUDA installation for GPU execution
- Prepared TreeVul or PrimeVul split files
- Frozen MITRE CWE View-1000 taxonomy CSV
- Pinned local CodeBERT encoder snapshot

## Install

```bash
conda env create -f environment.yml
conda activate cwemap-reproducible
python -m pip install -e 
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

`DATA_DIR` must contain `train_set.json`, `validation_set.json`, and `test_set.json`. 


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

Cache-only execution is the default. Live PGC annotation generation requires `ALLOW_API=1` and provider API key.

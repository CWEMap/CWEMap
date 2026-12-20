# CWEMap

## Installation

```bash
conda env create -f environment.yml  # If needed
conda activate cwemap
python -m pip install -r requirements.txt
bash scripts/validate_package.sh
```

## Dataset preparation

Required inputs: local CodeBERT snapshot, MITRE CWE View-1000 CSV, and:

```text
DATA_DIR/
  train_set.json
  validation_set.json
  test_set.json
```

```bash
python tools/prepare_primevul.py \
  --train /path/to/train.jsonl \
  --validation /path/to/validation.jsonl \
  --test /path/to/test.jsonl \
  --advisories /path/to/advisory_commit_references.jsonl \
  --taxonomy-csv /path/to/cwe_view_1000.csv \
  --out /path/to/prepared_primevul
```

## Full pipeline

```bash
export DATASET=treevul # treevul or primevul
export DATA_DIR=/path/to/prepared_dataset
export TAXONOMY_CSV=/path/to/cwe_view_1000.csv
export ENCODER=/path/to/local_codebert_snapshot
export ANNOTATION_CACHE=/path/to/phase_aware_annotation_cache
export OUT_DIR=/path/to/results/${DATASET}_full
export BACKEND=deepseek
export MODEL=deepseek-v4-flash
export DEVICE=auto
export ALLOW_API=1

bash scripts/run_preflight.sh
bash "experiments/${DATASET}/run.sh"
```

Set the corresponding API key in the environment:

deepseek: DEEPSEEK_API_KEY
openai: OPENAI_API_KEY
gemini: GEMINI_API_KEY

- Cache-only execution: `ALLOW_API=0`.
- Subset experiments: set `TRAIN_SIZE`, `VAL_SIZE`, `TEST_SIZE`.
- Configuration: `config/cwemap_pipeline.yaml`.


## Component ablations

```bash
export BASE_RUN_DIR=/path/to/results/${DATASET}_full
export OUT_DIR=/path/to/results/${DATASET}_ablations
bash "experiments/ablations/run_${DATASET}.sh"
```
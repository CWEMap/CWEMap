# 🛠️ CWEMap Replication Package

> **Fine-Grained CWE Classification of Security Patches through Cross-Patch Evidence Matching**  

![CWEMap Overview](./CWEMap_Overview.png)

This package provides the implementation and scripts for reproducing CWEMap experiments, including the full pipeline, cross-backbone evaluation, and separate component ablations.

## 1. Framework Overview

CWEMap predicts the CWE path addressed by an identified security-fixing commit. It uses historical patches as evidence and follows four main stages, followed by confidence estimation:

```text
🎯 Target security-fixing commit
             │
             ▼
🔎 1. Patch-Aware Vulnerability Retrieval (PVR)
   Retrieve top-k relevant historical patches from the training set.
             │
             ▼
🧱 2. Phase-Aware Patch Graph Construction (PGC)
   Extract security triples from BEFORE, DELTA, and AFTER phases.
             │
             ▼
🔗 3. Structural Evidence Alignment (SEA)
   ├── TCPEA: phase-aware structural correspondence matching
   └── NERP: node- and edge-level semantic evidence scoring
             │
             ▼
🌳 4. Hierarchical Taxonomy Reasoner (HTR)
   Predict a valid CWE path over the frozen CWE taxonomy.
             │
             ▼
📊 Confidence estimation
             │
             ▼
🏁 Predicted CWE path + supporting evidence
```

## 1. Datasets

**Dataset download:** [Google Drive](https://drive.google.com/drive/folders/1ZNNrLlSb7GIvuvNFKMNDHEvGxci6WppK?usp=sharing)

Required inputs: prepared TreeVul or PrimeVul splits, the frozen MITRE CWE View-1000 CSV, and a pinned local CodeBERT snapshot.

```text
Datasets/
├── treevul/
│   ├── train_set.json
│   ├── validation_set.json
│   └── test_set.json
└── primevul/
    ├── train_set.json
    ├── validation_set.json
    └── test_set.json
```

## 2. Installation

```bash
conda env create -f environment.yml  # If needed
conda activate cwemap
python -m pip install -r requirements.txt
bash scripts/validate_package.sh
```

## 3. Full CWEMap pipeline

From the package directory:

```bash
export DATASET=treevul  # treevul or primevul
export DATA_DIR="/path/to/Datasets/${DATASET}"
export TAXONOMY_CSV="/path/to/mitre_cwe_view_1000.csv"
export ENCODER="/path/to/pinned_codebert_snapshot"
export ANNOTATION_CACHE="/path/to/cwemap_triple_cache"
export BACKEND=deepseek
export MODEL=deepseek-v4-flash
export OUT_DIR="./results/${DATASET}_${BACKEND}_full"
export DEVICE=auto
export SEED=42
export ALLOW_API=1
```

Set the API key for the selected backend before execution:

| Backend | Model | API key |
|---|---|---|
| `deepseek` | `deepseek-v4-flash` | `DEEPSEEK_API_KEY` |
| `openai` | `gpt-4o-mini` | `OPENAI_API_KEY` |
| `gemini` | `gemini-2.5-flash` | `GEMINI_API_KEY` |

```bash
bash scripts/run_preflight.sh
bash scripts/run_cwemap_pipeline.sh
```

- Cache-only execution: `ALLOW_API=0` with matching annotations.
- Subset experiments: set `TRAIN_SIZE`, `VAL_SIZE`, and `TEST_SIZE`.
- Configuration: `config/cwemap_pipeline.yaml`.
- Use a new, empty `OUT_DIR` for each run.

## 4. Component ablations

After the full pipeline, retain the same dataset, taxonomy, encoder, cache, and provider settings.

```bash
export BASE_RUN_DIR="./results/${DATASET}_${BACKEND}_full"
export OUT_DIR="./results/${DATASET}_${BACKEND}_ablation"
bash scripts/run_component_ablation.sh
```

## 5. Cross-backbone evaluation

Retain the dataset and input paths. Configure all three provider keys for live generation.

```bash
export RUN_ROOT="./results/${DATASET}_backbone_comparison"
bash scripts/run_backbone_matrix.sh
```

## 6. Evaluation

Use the generated `benchmark_manifest.json` for all baseline evaluations.

```bash
python tools/paired_bootstrap_metrics.py \
  --proposed /path/to/cwemap/test_predictions.json \
  --baseline /path/to/baseline/test_predictions.json \
  --out /path/to/paired_bootstrap.json \
  --rounds 1000 --seed 42 --depth 3
```

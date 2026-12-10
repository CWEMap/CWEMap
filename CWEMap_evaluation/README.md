# 🛠️ CWEMap Replication Package

> **CWEMap: Graph-Guided Reasoning for Fine-Grained CWE Classification of Security Patches**  
> Release: `v0.5.1-reproducible`

![CWEMap Approach Overview](https://github.com/CWEMap/CWEMap/blob/d5f697b026bbc702f28bb528c013e9ed04648087/CWEMap.png?raw=true)

This package provides the implementation and scripts for reproducing CWEMap experiments, including the full pipeline, cross-backbone evaluation, and separate component ablations.

## 1. Framework Overview

CWEMap predicts the CWE path addressed by an **already identified security-fixing commit**. It uses historical patches as evidence and follows four main stages, followed by confidence estimation:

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

## 2. Datasets

CWEMap is evaluated on two public vulnerability benchmarks: **TreeVul** and **PrimeVul**.

**Dataset download:** [Google Drive](https://drive.google.com/drive/folders/1ZNNrLlSb7GIvuvNFKMNDHEvGxci6WppK?usp=sharing)

The full CWEMap pipeline expects preprocessed, commit-level JSON files with these exact names:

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

PrimeVul CWE-path evaluation is performed only on vulnerability-labeled commits with valid CWE annotations. Benign records are not CWE-path classification targets.

## 3. Repository Structure

```text
CWEMap_Reproducible/
├── cwemap_approach.py              # Preserved V4.6.1 production implementation
├── cwemap_pipeline.py              # Main CWEMap research pipeline
├── cwemap_component_ablation.py   # Separate component-ablation experiments
├── reproducibility.py
├── config/                         # Experiment configurations
├── scripts/                        # Run and utility scripts
├── taxonomy/                       # Taxonomy provenance and instructions
├── tools/                          # Preflight, metrics, and audit utilities
├── tests/                          # Automated tests
├── docs/                           # Method and reproduction documentation
├── results/                        # Experiment outputs
├── requirements.txt
└── environment.yml
```

## 4. Environment Setup

**Recommended environment:** Ubuntu 22.04 LTS, Python 3.12, and at least 16 GB RAM. An NVIDIA GPU (RTX 3090 or equivalent) is recommended for faster encoder inference; CPU execution may also be possible.

Create and activate the Conda environment:

```bash
conda env create -f environment.yml
conda activate cwemap-reproducible
```

Alternatively, install dependencies with pip:

```bash
pip install -r requirements.txt
```

Compile the main programs and run the automated tests:

```bash
python -m py_compile \
    cwemap_approach.py \
    cwemap_pipeline.py \
    cwemap_component_ablation.py

python -m unittest discover -s tests -v
```

## 5. Required Inputs

Prepare the following local resources before running experiments:

1. The processed TreeVul or PrimeVul split directory.
2. The frozen MITRE CWE View-1000 taxonomy CSV.
3. A local, pinned CodeBERT model/tokenizer directory.
4. The provider/model-specific PGC triple-extraction cache, or an API key if missing annotations will be generated live.

The CWEMap pipeline uses the supplied frozen taxonomy without silently augmenting it from training labels. Keep the dataset splits, taxonomy, encoder, and caches fixed across comparable experiments. The preserved V4.6.1 production implementation retains its historical Option B taxonomy policy; do not mix its outputs with those from `cwemap_pipeline.py`.

## 6. Run the Full CWEMap Pipeline

Set the paths and model configuration. Example for TreeVul with DeepSeek:

```bash
export DATA_DIR="/path/to/Datasets/treevul"
export TAXONOMY_CSV="/path/to/mitre_cwe_view_1000.csv"
export ENCODER="/path/to/pinned_codebert_snapshot"
export ANNOTATION_CACHE="/path/to/cwemap_triple_cache"

export BACKEND="deepseek"
export MODEL="deepseek-v4-flash"
export OUT_DIR="./results/treevul_deepseek_full"
export DEVICE="auto"
export SEED=42

bash scripts/run_cwemap_pipeline.sh
```

The default mode is **cache-only**. If required annotations are missing, the run stops instead of making API calls automatically. To allow live generation, export the API key for the selected provider and set `ALLOW_API=1`:

```bash
export DEEPSEEK_API_KEY="your-api-key"
# Or use OPENAI_API_KEY / GEMINI_API_KEY for the selected provider.
export ALLOW_API=1
bash scripts/run_cwemap_pipeline.sh
```

Supported backends are `deepseek`, `openai`, and `gemini`. Use an exact model identifier available to your API account. Do not commit API keys to GitHub.

## 7. Separate Component Ablation Experiments

Run the full pipeline first. Then run the three ablations separately, using the same dataset, taxonomy, encoder, and split configuration:

```bash
export BASE_RUN_DIR="./results/treevul_deepseek_full"
export DATA_DIR="/path/to/Datasets/treevul"
export TAXONOMY_CSV="/path/to/mitre_cwe_view_1000.csv"
export ENCODER="/path/to/pinned_codebert_snapshot"
export ANNOTATION_CACHE="/path/to/cwemap_triple_cache"
export OUT_DIR="./results/treevul_deepseek_ablation"

bash scripts/run_component_ablation.sh
```

The ablations follow the defined component-removal settings:

| Variant | Change |
|---|---|
| **W/O PVR** | Replace patch-aware retrieval with semantic-only retrieval. |
| **W/O SEA** | Disable TCPEA and NERP; use PVR retrieval scores with historical CWE paths. |
| **W/O HTR** | Replace hierarchical decoding with flat NERP-weighted CWE-path voting. |

**PGC remains unchanged across all three variants.** The ablation runner checks that the base-run inputs and experiment fingerprints match.

## 8. Cross-Backbone Evaluation

The backbone runner executes the configured DeepSeek, OpenAI, and Gemini experiments in separate output directories:

```bash
export DATA_DIR="/path/to/Datasets/treevul"
export TAXONOMY_CSV="/path/to/mitre_cwe_view_1000.csv"
export ENCODER="/path/to/pinned_codebert_snapshot"
export ANNOTATION_CACHE="/path/to/provider_model_triple_cache"
export RUN_ROOT="./results/backbone_comparison"

bash scripts/run_backbone_matrix.sh
```

Keep the prompt, input context, output schema, dataset splits, and all non-backbone settings fixed when comparing LLMs. The default mode is cache-only; authorize live API generation explicitly when required.

## 9. Phase-Aware Triple Extraction

PGC extracts structured, directed security triples in three phases:

- `BEFORE`: vulnerable state before the repair.
- `DELTA`: security-relevant repair transformation.
- `AFTER`: corrected or safer state supported by the code.

Each triple contains `head`, `relation`, `tail`, node types, and an `observed` or `inferred` evidence label. Supported cross-phase edges are represented separately using `corr` (same program entity) or `dep` (dependency between distinct entities). The implementation uses a validated JSON schema; plain three-field tuples are not the complete output format.

## 10. Evaluation and Outputs

The evaluation reports:

- Weighted F1
- Macro F1
- Matthews Correlation Coefficient (MCC)
- Path Fraction (PF)
- Exact CWE-path accuracy

Important full-pipeline outputs include `run_config.json`, `validation_metrics.json`, `test_metrics.json`, `test_predictions.json`, and `manifest.json`. The separate ablation run produces per-variant metrics and `ablation_summary.json`.

## 11. Citation and Reproducibility Note

Please cite the associated CWEMap paper using its final publication metadata.

The package includes the implementation, scripts, configurations, and software tests. Dataset files, the taxonomy export, CodeBERT checkpoint, complete triple caches, API credentials, and external baseline predictions must be obtained or generated separately. Automated tests are software-level checks; they do not by themselves reproduce the reported TreeVul/PrimeVul results. Claim numerical reproduction only after the full experiments and all three ablations have completed and their predictions and metrics have been independently checked.

For implementation details, see [`docs/PIPELINE_ALIGNMENT.md`](docs/PIPELINE_ALIGNMENT.md) and [`VALIDATION_REPORT.md`](VALIDATION_REPORT.md).

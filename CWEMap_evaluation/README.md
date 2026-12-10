## 3. CWEMap Structure

```text
CWEMap_evalution/
├── cwemap_approach.py 
├── cwemap_pipeline.py 
├── cwemap_component_ablation.py  
├── reproducibility.py
├── config/ 
├── scripts/
├── taxonomy/
├── tools/ 
├── tests/  
├── docs/    
├── results/ 
├── requirements.txt
└── environment.yml
```

## 4. Environment Setup

**Recommended environment:** Ubuntu 22.04 LTS, Python 3.12, and at least 16 GB RAM. An NVIDIA GPU (RTX 3090 or equivalent) is recommended for faster.

Create and activate the Conda environment:

```bash
conda env create -f environment.yml
conda activate cwemap-reproducible
```

Alternatively, install dependencies with pip:

```bash
pip install -r requirements.txt
```

Compile the main programs:

```bash
python -m py_compile \
    cwemap_approach.py \
    cwemap_pipeline.py \
    cwemap_component_ablation.py

```

## 5. Required Inputs

Prepare the following local resources before running experiments:

1. The processed TreeVul or PrimeVul split directory.
2. The frozen MITRE CWE View-1000 taxonomy CSV.
3. A local, pinned CodeBERT model/tokenizer directory.
4. The model-specific PGC triple-extraction cache, or an API key if missing annotations will be generated live.

The CWEMap pipeline uses the supplied frozen taxonomy without silently augmenting it from training labels.

## 6. Run the Full CWEMap Pipeline

Set the paths and model configuration:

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


```bash
export DEEPSEEK_API_KEY="your-api-key"
# Or use OPENAI_API_KEY / GEMINI_API_KEY for the selected provider.
export ALLOW_API=1
bash scripts/run_cwemap_pipeline.sh
```

Supported backends are `deepseek`, `openai`, and `gemini`.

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

PGC remains unchanged across all three variants. The ablation runner checks that the base-run inputs and experiment.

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

Keep the prompt, input context, output schema, dataset splits, and all non-backbone settings.

## 9. Phase-Aware Triple Extraction

PGC extracts structured, directed security triples in three phases:

- `BEFORE`: vulnerable state before the repair.
- `DELTA`: security-relevant repair transformation.
- `AFTER`: corrected or safer state supported by the code.

Each triple contains `head`, `relation`, `tail`, node types, and an `observed` or `inferred` evidence label.
## 10. Evaluation and Outputs

The evaluation reports:

- Weighted F1
- Macro F1
- Matthews Correlation Coefficient (MCC)
- Path Fraction (PF)

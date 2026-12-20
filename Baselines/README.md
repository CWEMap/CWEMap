CWEMap Baselines
================

Commit-level CWE classification on TreeVul and PrimeVul with the frozen MITRE CWE View 1000 taxonomy.

Methods: TreeVul, VPFinder, VulReaD, and Vanilla LLM

Environment

```bash
conda activate cwemap
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Inputs

Use the CWEMap dataset partitions and benchmark manifest from the corresponding experiment. The dataset directory contains train_set.json, validation_set.json and test_set.json. Use the identical frozen taxonomy CSV.

```bash
export DATASET=treevul
export DATA_DIR=/path/to/splits
export TAXONOMY_CSV=/path/to/cwe_view_1000.csv
export BENCHMARK_MANIFEST=/path/to/cwemap/results/benchmark_manifest.json
export OUTPUT_ROOT=/path/to/baseline/results
export ABSTRACTION_CLASSES_JSON=/path/to/vulread_abstraction_classes.json
```

Set DEEPSEEK_API_KEY in the server environment before launching the API-based methods.

```bash
bash scripts/run_all.sh
```

Individual methods can also be executed:

```bash
bash scripts/run_treevul.sh
bash scripts/run_vpfinder.sh
bash scripts/run_vulread.sh
bash scripts/run_vanilla_llm.sh
bash scripts/run_vanilla_backbone_matrix.sh
```
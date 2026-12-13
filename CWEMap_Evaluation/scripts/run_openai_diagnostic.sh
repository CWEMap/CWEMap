#!/usr/bin/env bash
set -euo pipefail
: "${DATA_DIR:?Set DATA_DIR}"
: "${ENCODER:?Set ENCODER}"
: "${OPENAI_API_KEY:?Set OPENAI_API_KEY}"
: "${OUT:=./results/openai_diagnostic}"
: "${ANNOTATION_CACHE_DIR:=$OUT/annotation_cache}"
SEED="${SEED:-42}"
TRAIN_SIZE="${TRAIN_SIZE:-8}"
VAL_SIZE="${VAL_SIZE:-4}"
TEST_SIZE="${TEST_SIZE:-4}"
MODEL="${MODEL:-auto}"
BACKEND="openai"
export PYTHONHASHSEED="$SEED" CUBLAS_WORKSPACE_CONFIG="${CUBLAS_WORKSPACE_CONFIG:-:4096:8}"
TAX_ARGS=()
if [[ -n "${TAXONOMY_CSV:-}" && -f "$TAXONOMY_CSV" ]]; then TAX_ARGS=(--taxonomy-csv "$TAXONOMY_CSV");
elif [[ -n "${TAXONOMY_JSON:-}" && -f "$TAXONOMY_JSON" ]]; then TAX_ARGS=(--taxonomy-json "$TAXONOMY_JSON");
else echo 'Set a valid TAXONOMY_CSV or TAXONOMY_JSON' >&2; exit 2; fi
python tools/check_openai_models.py
python cwemap_approach.py \
  --stage full --data-dir "$DATA_DIR" --out "$OUT" "${TAX_ARGS[@]}" --encoder "$ENCODER" \
  --train-size "$TRAIN_SIZE" --val-size "$VAL_SIZE" --test-size "$TEST_SIZE" \
  --seed "$SEED" --backend openai --model "$MODEL" \
  --annotation-cache-dir "$ANNOTATION_CACHE_DIR" \
  --pvr-mode rrf --top-k 16 --beam 5 --budget 3000 \
  --role-annotations on --role-policy soft --anchor-policy structural \
  --save-graphs --allow-paid-api
python tools/recompute_metrics.py "$OUT/test_predictions_with_ground_truth.json" --compare "$OUT/metrics.json"
CACHE_PATH=$(python - "$OUT/metrics.json" <<'PYMETRICS'
import json,sys
print(json.load(open(sys.argv[1],encoding="utf-8")).get("annotation_cache_dir") or "")
PYMETRICS
)
if [[ -n "$CACHE_PATH" && -d "$CACHE_PATH" ]]; then
  python tools/audit_annotation_cache.py "$CACHE_PATH" --provider "$BACKEND" --out "$OUT"
fi
python tools/hash_artifacts.py "$OUT"

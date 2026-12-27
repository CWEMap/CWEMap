#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${DATASET:?Set DATASET to treevul or primevul}"
: "${DATA_DIR:?Set DATA_DIR to directory containing train_set.json, validation_set.json, test_set.json}"
: "${TAXONOMY_CSV:?Set TAXONOMY_CSV to the frozen MITRE CWE View-1000 CSV}"
: "${ANNOTATION_CACHE:?Set ANNOTATION_CACHE to the model-specific triple cache root}"
: "${OUT_DIR:?Set OUT_DIR to a new, empty experiment output directory}"
: "${BACKEND:?Set BACKEND to deepseek, openai, or gemini}"
: "${MODEL:?Set MODEL to the exact provider model ID}"
: "${ENCODER:?Set ENCODER to a pinned local CodeBERT snapshot directory}"
args=()
if [[ "${ALLOW_API:-0}" == "1" ]]; then args+=(--allow-api); fi
if [[ -n "${INPUT_PRICE_PER_MILLION:-}" && -n "${OUTPUT_PRICE_PER_MILLION:-}" ]]; then
  args+=(--input-price-per-million "$INPUT_PRICE_PER_MILLION" --output-price-per-million "$OUTPUT_PRICE_PER_MILLION")
fi
SPLIT_ARGS=()
if [[ -n "${TRAIN_SIZE:-}" ]]; then SPLIT_ARGS+=(--train-size "$TRAIN_SIZE"); fi
if [[ -n "${VAL_SIZE:-}" ]]; then SPLIT_ARGS+=(--val-size "$VAL_SIZE"); fi
if [[ -n "${TEST_SIZE:-}" ]]; then SPLIT_ARGS+=(--test-size "$TEST_SIZE"); fi
for pair in "TOP_K:top-k" "BEAM:beam" "RELATION_THRESHOLD:relation-threshold" "SEARCH_BUDGET:search-budget" "CORE_DEPTH:core-depth" "MAX_CWE_DEPTH:max-cwe-depth" "SEED:seed"; do
  name="${pair%%:*}"
  flag="${pair#*:}"
  if [[ -n "${!name:-}" ]]; then args+=("--$flag" "${!name}"); fi
done
if [[ -n "${CWE_MAP_CONFIG:-}" ]]; then args+=(--config "$CWE_MAP_CONFIG"); fi
"${PYTHON:-python}" "$ROOT/cwemap_pipeline.py" \
  --dataset "$DATASET" --data-dir "$DATA_DIR" --taxonomy-csv "$TAXONOMY_CSV" \
  --cache-dir "$ANNOTATION_CACHE" --out "$OUT_DIR" \
  --backend "$BACKEND" --model "$MODEL" \
  --encoder "$ENCODER" --device "${DEVICE:-auto}" \
  "${SPLIT_ARGS[@]}" "${args[@]}" "$@"

"${PYTHON:-python}" "$ROOT/tools/recompute_metrics.py" "$OUT_DIR/test_predictions.json" \
  --compare "$OUT_DIR/test_metrics.json" \
  --out "$OUT_DIR/test_metrics_recomputed.json"

"${PYTHON:-python}" "$ROOT/tools/hash_artifacts.py" "$OUT_DIR"

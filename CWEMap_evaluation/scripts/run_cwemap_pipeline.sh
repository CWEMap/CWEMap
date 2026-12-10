#!/usr/bin/env bash
set -euo pipefail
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
python cwemap_pipeline.py \
  --data-dir "$DATA_DIR" --taxonomy-csv "$TAXONOMY_CSV" \
  --cache-dir "$ANNOTATION_CACHE" --out "$OUT_DIR" \
  --backend "$BACKEND" --model "$MODEL" \
  --encoder "$ENCODER" --device "${DEVICE:-auto}" \
  --train-size "${TRAIN_SIZE:-5233}" \
  --val-size "${VAL_SIZE:-654}" \
  --test-size "${TEST_SIZE:-654}" \
  --top-k "${TOP_K:-16}" --beam "${BEAM:-5}" \
  --relation-threshold "${RELATION_THRESHOLD:-0.65}" \
  --search-budget "${SEARCH_BUDGET:-3000}" \
  --core-depth "${CORE_DEPTH:-1}" \
  --max-cwe-depth "${MAX_CWE_DEPTH:-3}" \
  --seed "${SEED:-42}" "${args[@]}" "$@"

#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${DATASET:?Set DATASET to treevul or primevul}"
: "${DATA_DIR:?Set DATA_DIR to the directory containing train_set.json, validation_set.json, test_set.json}"
: "${ENCODER:?Set ENCODER to the pinned local CodeBERT checkpoint}"
: "${OUT:=./results/preflight}"
SEED="${SEED:-42}"
export PYTHONHASHSEED="$SEED"
export CUBLAS_WORKSPACE_CONFIG="${CUBLAS_WORKSPACE_CONFIG:-:4096:8}"
: "${TAXONOMY_CSV:?Set TAXONOMY_CSV to the frozen MITRE CWE View-1000 CSV}"
CACHE_ARGS=()
CACHE_PATH="${ANNOTATION_CACHE:-${ANNOTATION_CACHE_DIR:-}}"
if [[ -n "$CACHE_PATH" ]]; then
  mkdir -p "$CACHE_PATH"
  CACHE_ARGS=(--annotation-cache "$CACHE_PATH")
fi
PROVIDER_ARGS=(--backend "${BACKEND:-deepseek}")
if [[ "${ALLOW_API:-0}" == "1" ]]; then PROVIDER_ARGS+=(--allow-api); fi
"${PYTHON:-python}" "$ROOT/tools/preflight.py" "${PROVIDER_ARGS[@]}" --dataset "$DATASET" --data-dir "$DATA_DIR" --taxonomy-csv "$TAXONOMY_CSV" --encoder "$ENCODER" --out "$OUT" --seed "$SEED" "${CACHE_ARGS[@]}" --require-local-encoder

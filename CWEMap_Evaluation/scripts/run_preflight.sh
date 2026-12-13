#!/usr/bin/env bash
set -euo pipefail
: "${DATASET:?Set DATASET to treevul or primevul}"
: "${DATA_DIR:?Set DATA_DIR to the directory containing train_set.json, validation_set.json, test_set.json}"
: "${ENCODER:?Set ENCODER to the pinned local CodeBERT checkpoint}"
: "${OUT:=./results/preflight}"
SEED="${SEED:-42}"
export PYTHONHASHSEED="$SEED"
export CUBLAS_WORKSPACE_CONFIG="${CUBLAS_WORKSPACE_CONFIG:-:4096:8}"
TAX_ARGS=()
if [[ -n "${TAXONOMY_CSV:-}" ]]; then TAX_ARGS=(--taxonomy-csv "$TAXONOMY_CSV"); elif [[ -n "${TAXONOMY_JSON:-}" ]]; then TAX_ARGS=(--taxonomy-json "$TAXONOMY_JSON"); else echo 'Set TAXONOMY_CSV or TAXONOMY_JSON' >&2; exit 2; fi
CACHE_ARGS=()
CACHE_PATH="${ANNOTATION_CACHE:-${ANNOTATION_CACHE_DIR:-}}"
if [[ -n "$CACHE_PATH" ]]; then
  mkdir -p "$CACHE_PATH"
  CACHE_ARGS=(--annotation-cache "$CACHE_PATH")
fi
python tools/preflight.py --dataset "$DATASET" --data-dir "$DATA_DIR" "${TAX_ARGS[@]}" --encoder "$ENCODER" --out "$OUT" --seed "$SEED" "${CACHE_ARGS[@]}" --require-local-encoder

#!/usr/bin/env bash
set -euo pipefail
: "${DATA_DIR:?Set DATA_DIR}"
: "${ENCODER:?Set ENCODER}"
: "${EVIDENCE_SOURCE:?Set EVIDENCE_SOURCE to compatible saved V4.6.1 evidence}"
: "${OUT:=./results/diagnostic_replay}"
SEED="${SEED:-42}"
export PYTHONHASHSEED="$SEED" CUBLAS_WORKSPACE_CONFIG="${CUBLAS_WORKSPACE_CONFIG:-:4096:8}"
TAX_ARGS=()
if [[ -n "${TAXONOMY_CSV:-}" ]]; then TAX_ARGS=(--taxonomy-csv "$TAXONOMY_CSV"); elif [[ -n "${TAXONOMY_JSON:-}" ]]; then TAX_ARGS=(--taxonomy-json "$TAXONOMY_JSON"); fi
python cwemap_approach.py --stage htr-only --evidence-source "$EVIDENCE_SOURCE" --out "$OUT" --data-dir "$DATA_DIR" "${TAX_ARGS[@]}" --encoder "$ENCODER" --train-size "${TRAIN_SIZE:-350}" --val-size "${VAL_SIZE:-50}" --test-size "${TEST_SIZE:-100}" --seed "$SEED" --cache-only

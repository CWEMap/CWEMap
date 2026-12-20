#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${DATASET:?Set DATASET to treevul or primevul}"
: "${DATA_DIR:?Set DATA_DIR}"
: "${TAXONOMY_CSV:?Set TAXONOMY_CSV}"
: "${ANNOTATION_CACHE:?Set ANNOTATION_CACHE}"
: "${RUN_ROOT:?Set RUN_ROOT}"
: "${ENCODER:?Set ENCODER to a pinned local CodeBERT snapshot}"
mkdir -p "$RUN_ROOT"
run_one() {
  local backend="$1"
  local model="$2"
  local model_slug="${model//[^A-Za-z0-9_.-]/_}"
  DATASET="$DATASET" BACKEND="$backend" MODEL="$model" OUT_DIR="$RUN_ROOT/$backend-$model_slug" \
    bash "$ROOT/scripts/run_cwemap_pipeline.sh"
}
run_one deepseek "${DEEPSEEK_MODEL:-deepseek-v4-flash}"
run_one openai "${OPENAI_MODEL:-gpt-4o-mini}"
run_one gemini "${GEMINI_MODEL:-gemini-2.5-flash}"

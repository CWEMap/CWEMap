#!/usr/bin/env bash
set -euo pipefail
: "${DATA_DIR:?Set DATA_DIR}"
: "${TAXONOMY_CSV:?Set TAXONOMY_CSV}"
: "${ANNOTATION_CACHE:?Set ANNOTATION_CACHE}"
: "${RUN_ROOT:?Set RUN_ROOT}"
: "${ENCODER:?Set ENCODER to a pinned local CodeBERT snapshot}"
mkdir -p "$RUN_ROOT"
run_one() {
  BACKEND="$1" MODEL="$2" OUT_DIR="$RUN_ROOT/$1-$2" \
    bash scripts/run_cwemap_pipeline.sh
}
run_one deepseek deepseek-v4-flash
run_one openai gpt-4o-mini
run_one gemini gemini-2.5-flash

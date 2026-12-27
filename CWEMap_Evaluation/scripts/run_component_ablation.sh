#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${BASE_RUN_DIR:?Set BASE_RUN_DIR to a completed full-pipeline run}"
: "${DATA_DIR:?Set DATA_DIR to the exact dataset split directory used by the base run}"
: "${TAXONOMY_CSV:?Set TAXONOMY_CSV to the exact frozen View-1000 CSV used by the base run}"
: "${ENCODER:?Set ENCODER to the exact pinned CodeBERT snapshot used by the base run}"
: "${OUT_DIR:?Set OUT_DIR to a new, empty component-ablation output directory}"
args=()
if [[ -n "${ANNOTATION_CACHE:-}" ]]; then args+=(--cache-dir "$ANNOTATION_CACHE"); fi
if [[ "${ALLOW_API:-0}" == "1" ]]; then args+=(--allow-api); fi
"${PYTHON:-python}" "$ROOT/cwemap_component_ablation.py" \
  --base-run-dir "$BASE_RUN_DIR" \
  --data-dir "$DATA_DIR" \
  --taxonomy-csv "$TAXONOMY_CSV" \
  --encoder "$ENCODER" \
  --out "$OUT_DIR" \
  --device "${DEVICE:-auto}" "${args[@]}" "$@"

#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
: "${DATASET:?Set DATASET to treevul or primevul}"
: "${DATA_DIR:?Set DATA_DIR}"
: "${TAXONOMY_CSV:?Set TAXONOMY_CSV}"
: "${ANNOTATION_CACHE:?Set ANNOTATION_CACHE}"
: "${ENCODER:?Set ENCODER}"
RUN_ID="${RUN_ID:-backbone_matrix_$(date -u +%Y%m%dT%H%M%SZ)}"
if [[ ! "$RUN_ID" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "RUN_ID may contain only letters, digits, dot, underscore and hyphen." >&2
  exit 2
fi
export RUN_ROOT="${RUN_ROOT:-$ROOT/results/BackboneMatrix/$RUN_ID}"
mkdir -p "$RUN_ROOT"
LOG_FILE="$RUN_ROOT/console.log"
set +e
bash scripts/run_backbone_matrix.sh 2>&1 | tee "$LOG_FILE"
STATUS=${PIPESTATUS[0]}
set -e
bash scripts/capture_environment.sh "$RUN_ROOT/environment"
python tools/hash_artifacts.py "$RUN_ROOT"
printf 'Backbone matrix directory: %s\nExit status: %s\n' "$RUN_ROOT" "$STATUS"
exit "$STATUS"

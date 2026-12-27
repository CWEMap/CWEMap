#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ $# -lt 2 ]]; then
  echo "Usage: bash experiments/run_dataset.sh {treevul|primevul} RUN_ID [extra runner arguments...]" >&2
  exit 2
fi
DATASET="${1,,}"
RUN_ID="$2"
shift 2
if [[ ! "$RUN_ID" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "RUN_ID may contain only letters, digits, dot, underscore and hyphen." >&2
  exit 2
fi

case "$DATASET" in
  treevul)
    DEFAULT_OUT="$ROOT/results/TreeVul/$RUN_ID"
    RUNNER="scripts/run_treevul.sh"
    ;;
  primevul)
    DEFAULT_OUT="$ROOT/results/PrimeVul/$RUN_ID"
    RUNNER="scripts/run_primevul.sh"
    ;;
  *)
    echo "Dataset must be treevul or primevul." >&2
    exit 2
    ;;
esac

: "${DATA_DIR:?Set DATA_DIR to the supplied original split directory (TreeVul commits or PrimeVul function records)}"
: "${TAXONOMY_CSV:?Set TAXONOMY_CSV to the frozen CWE View-1000 CSV}"
: "${ENCODER:?Set ENCODER to the pinned local CodeBERT snapshot}"
: "${ANNOTATION_CACHE:?Set ANNOTATION_CACHE to the provider/model triple-cache root}"
: "${BACKEND:?Set BACKEND to deepseek, openai or gemini}"
: "${MODEL:?Set MODEL to the exact provider model ID}"
export DATASET="$DATASET"
export OUT_DIR="${OUT_DIR:-$DEFAULT_OUT}"

if [[ -d "$OUT_DIR" ]] && find "$OUT_DIR" -mindepth 1 -print -quit | grep -q .; then
  echo "Output directory is non-empty; choose a new RUN_ID or OUT_DIR: $OUT_DIR" >&2
  exit 2
fi
mkdir -p "$(dirname "$OUT_DIR")"
LOG_FILE="${OUT_DIR}.console.log"

set +e
bash "$RUNNER" "$@" 2>&1 | tee "$LOG_FILE"
STATUS=${PIPESTATUS[0]}
set -e

mkdir -p "$OUT_DIR"
cp "$LOG_FILE" "$OUT_DIR/console.log"
bash scripts/capture_environment.sh "$OUT_DIR/environment"
"${PYTHON:-python}" tools/hash_artifacts.py "$OUT_DIR"
printf 'Run directory: %s\nConsole log: %s\nExit status: %s\n' "$OUT_DIR" "$OUT_DIR/console.log" "$STATUS"
exit "$STATUS"

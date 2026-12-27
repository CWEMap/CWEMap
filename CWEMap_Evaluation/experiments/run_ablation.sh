#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ $# -lt 2 ]]; then
  echo "Usage: bash experiments/run_ablation.sh {treevul|primevul} RUN_ID [extra arguments...]" >&2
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
  treevul) DEFAULT_OUT="$ROOT/results/Ablations/TreeVul/$RUN_ID" ;;
  primevul) DEFAULT_OUT="$ROOT/results/Ablations/PrimeVul/$RUN_ID" ;;
  *) echo "Dataset must be treevul or primevul." >&2; exit 2 ;;
esac
: "${BASE_RUN_DIR:?Set BASE_RUN_DIR to the completed full-pipeline run directory}"
: "${DATA_DIR:?Set DATA_DIR to the exact split directory used by the full run}"
: "${TAXONOMY_CSV:?Set TAXONOMY_CSV to the exact frozen taxonomy CSV}"
: "${ENCODER:?Set ENCODER to the exact pinned CodeBERT snapshot}"
export OUT_DIR="${OUT_DIR:-$DEFAULT_OUT}"
if [[ -d "$OUT_DIR" ]] && find "$OUT_DIR" -mindepth 1 -print -quit | grep -q .; then
  echo "Output directory is non-empty; choose a new RUN_ID or OUT_DIR: $OUT_DIR" >&2
  exit 2
fi
mkdir -p "$(dirname "$OUT_DIR")"
LOG_FILE="${OUT_DIR}.console.log"
set +e
bash scripts/run_component_ablation.sh "$@" 2>&1 | tee "$LOG_FILE"
STATUS=${PIPESTATUS[0]}
set -e
mkdir -p "$OUT_DIR"
cp "$LOG_FILE" "$OUT_DIR/console.log"
if [[ "$STATUS" -eq 0 ]]; then
  for variant in without_pvr without_sea without_htr; do
    "${PYTHON:-python}" tools/recompute_metrics.py "$OUT_DIR/$variant/test_predictions.json" \
      --compare "$OUT_DIR/$variant/test_metrics.json" \
      --out "$OUT_DIR/$variant/test_metrics_recomputed.json"
  done
fi
for variant in without_pvr without_sea without_htr; do
  if [[ -d "$OUT_DIR/$variant" ]]; then
    "${PYTHON:-python}" tools/hash_artifacts.py "$OUT_DIR/$variant"
  fi
done
bash scripts/capture_environment.sh "$OUT_DIR/environment"
"${PYTHON:-python}" tools/hash_artifacts.py "$OUT_DIR"
printf 'Ablation directory: %s\nConsole log: %s\nExit status: %s\n' "$OUT_DIR" "$OUT_DIR/console.log" "$STATUS"
exit "$STATUS"

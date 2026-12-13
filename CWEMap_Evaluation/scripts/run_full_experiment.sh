#!/usr/bin/env bash
# LEGACY V4.6.1 runner; not the manuscript-aligned research pipeline.
set -euo pipefail
echo 'WARNING: this is the legacy V4.6.1 runner. Use scripts/run_treevul.sh or scripts/run_primevul.sh for manuscript-aligned experiments.' >&2
: "${DATA_DIR:?Set DATA_DIR to the directory containing train_set.json, validation_set.json, test_set.json}"
: "${ENCODER:?Set ENCODER to the pinned local CodeBERT checkpoint}"
: "${OUT:=./results/openai_full_experiment}"
SEED="${SEED:-42}"
TRAIN_SIZE="${TRAIN_SIZE:-5226}"
VAL_SIZE="${VAL_SIZE:-642}"
TEST_SIZE="${TEST_SIZE:-653}"
BACKEND="${BACKEND:-openai}"
MODEL="${MODEL:-auto}"
export PYTHONHASHSEED="$SEED" CUBLAS_WORKSPACE_CONFIG="${CUBLAS_WORKSPACE_CONFIG:-:4096:8}"
TAX_ARGS=()
if [[ -n "${TAXONOMY_CSV:-}" && -f "$TAXONOMY_CSV" ]]; then TAX_ARGS=(--taxonomy-csv "$TAXONOMY_CSV");
elif [[ -n "${TAXONOMY_JSON:-}" && -f "$TAXONOMY_JSON" ]]; then TAX_ARGS=(--taxonomy-json "$TAXONOMY_JSON");
else echo 'Set a valid TAXONOMY_CSV or TAXONOMY_JSON' >&2; exit 2; fi
CACHE_DIR_ARGS=()
[[ -n "${ANNOTATION_CACHE_DIR:-}" ]] && CACHE_DIR_ARGS=(--annotation-cache-dir "$ANNOTATION_CACHE_DIR")
if [[ "${ALLOW_PAID_API:-0}" == "1" ]]; then
  [[ "$BACKEND" == "openai" ]] && : "${OPENAI_API_KEY:?Set OPENAI_API_KEY}"
  [[ "$BACKEND" == "deepseek" ]] && : "${DEEPSEEK_API_KEY:?Set DEEPSEEK_API_KEY}"
  API_ARGS=(--allow-paid-api)
else
  API_ARGS=(--cache-only)
  if [[ "$BACKEND" == "openai" && "$MODEL" == "auto" ]]; then
    if [[ -n "${OPENAI_RESOLVED_MODEL:-}" ]]; then MODEL="$OPENAI_RESOLVED_MODEL";
    else echo 'Cache-only OpenAI run requires MODEL=<resolved-model> or OPENAI_RESOLVED_MODEL. Run tools/check_openai_models.py first.' >&2; exit 2; fi
  fi
fi
python cwemap_approach.py --stage full --out "$OUT" --data-dir "$DATA_DIR" "${TAX_ARGS[@]}" \
  --encoder "$ENCODER" --train-size "$TRAIN_SIZE" --val-size "$VAL_SIZE" --test-size "$TEST_SIZE" \
  --seed "$SEED" --backend "$BACKEND" --model "$MODEL" --pvr-mode "${PVR_MODE:-rrf}" \
  --top-k "${TOP_K:-16}" --beam "${BEAM:-5}" --budget "${BUDGET:-3000}" \
  --role-policy "${ROLE_POLICY:-soft}" --role-annotations on --anchor-policy "${ANCHOR_POLICY:-structural}" \
  --save-graphs "${API_ARGS[@]}" "${CACHE_DIR_ARGS[@]}"
python tools/recompute_metrics.py "$OUT/test_predictions_with_ground_truth.json" --compare "$OUT/metrics.json"
CACHE_PATH=$(python - "$OUT/metrics.json" <<'PYMETRICS'
import json,sys
print(json.load(open(sys.argv[1],encoding="utf-8")).get("annotation_cache_dir") or "")
PYMETRICS
)
if [[ -n "$CACHE_PATH" && -d "$CACHE_PATH" ]]; then
  python tools/audit_annotation_cache.py "$CACHE_PATH" --provider "$BACKEND" --out "$OUT"
fi
python tools/hash_artifacts.py "$OUT"

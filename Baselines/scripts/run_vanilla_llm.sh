set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON:-python}"
DATASET="${DATASET:?Set DATASET to treevul or primevul}"
DATA_DIR="${DATA_DIR:?Set DATA_DIR to the original split directory}"
TAXONOMY_CSV="${TAXONOMY_CSV:?Set TAXONOMY_CSV to the frozen MITRE CWE View-1000 CSV}"
OUTPUT_ROOT="${OUTPUT_ROOT:-${ROOT_DIR}/results}"
PRICE_ARGS=()
if [[ -n "${VANILLA_INPUT_PRICE:-}" && -n "${VANILLA_OUTPUT_PRICE:-}" ]]; then PRICE_ARGS=(--input-price-per-million "${VANILLA_INPUT_PRICE}" --output-price-per-million "${VANILLA_OUTPUT_PRICE}"); fi
RUN_CONFIG_ARGS=()
if [[ -n "${BENCHMARK_MANIFEST:-}" ]]; then RUN_CONFIG_ARGS+=(--benchmark-manifest "${BENCHMARK_MANIFEST}"); fi
if [[ -n "${RUN_CONFIG:-}" ]]; then RUN_CONFIG_ARGS+=(--run-config "${RUN_CONFIG}"); fi
if [[ -z "${BENCHMARK_MANIFEST:-}" && -z "${RUN_CONFIG:-}" ]]; then
    printf '%s\n' 'Set BENCHMARK_MANIFEST to CWEMap benchmark_manifest.json or RUN_CONFIG to its run_config.json' >&2
    exit 2
fi
"${PYTHON_BIN}" "${ROOT_DIR}/tools/preflight.py" --baseline vanilla --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --dataset "${DATASET}" "${RUN_CONFIG_ARGS[@]}" --require-api-key --api-key-env "${VANILLA_API_KEY_ENV:-DEEPSEEK_API_KEY}"
"${PYTHON_BIN}" "${ROOT_DIR}/vanilla_llm.py" --dataset "${DATASET}" --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --out "${OUTPUT_ROOT}/vanilla_llm" "${RUN_CONFIG_ARGS[@]}" --model "${VANILLA_MODEL:-deepseek-v4-flash}" --shots "${VANILLA_SHOTS:-0}" --api-key-env "${VANILLA_API_KEY_ENV:-DEEPSEEK_API_KEY}" --base-url "${VANILLA_BASE_URL:-https://api.deepseek.com}" "${PRICE_ARGS[@]}"

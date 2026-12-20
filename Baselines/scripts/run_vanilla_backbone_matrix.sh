set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON:-python}"
DATASET="${DATASET:?Set DATASET to treevul or primevul}"
DATA_DIR="${DATA_DIR:?Set DATA_DIR to the original split directory}"
TAXONOMY_CSV="${TAXONOMY_CSV:?Set TAXONOMY_CSV to the frozen MITRE CWE View-1000 CSV}"
OUTPUT_ROOT="${OUTPUT_ROOT:-${ROOT_DIR}/results/backbone_matrix}"
SHOTS="${VANILLA_SHOTS:?Set VANILLA_SHOTS to the demonstration count used in the experiment}"
RUN_CONFIG_ARGS=()
if [[ -n "${BENCHMARK_MANIFEST:-}" ]]; then RUN_CONFIG_ARGS+=(--benchmark-manifest "${BENCHMARK_MANIFEST}"); fi
if [[ -n "${RUN_CONFIG:-}" ]]; then RUN_CONFIG_ARGS+=(--run-config "${RUN_CONFIG}"); fi
if [[ -z "${BENCHMARK_MANIFEST:-}" && -z "${RUN_CONFIG:-}" ]]; then
    printf '%s\n' 'Set BENCHMARK_MANIFEST to CWEMap benchmark_manifest.json or RUN_CONFIG to its run_config.json' >&2
    exit 2
fi
run_model() {
    local name="$1"
    local model="$2"
    local base_url="$3"
    local api_key_env="$4"
    "${PYTHON_BIN}" "${ROOT_DIR}/tools/preflight.py" --baseline vanilla --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --dataset "${DATASET}" "${RUN_CONFIG_ARGS[@]}" --require-api-key --api-key-env "${api_key_env}"
    "${PYTHON_BIN}" "${ROOT_DIR}/vanilla_llm.py" --dataset "${DATASET}" --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --out "${OUTPUT_ROOT}/${name}" "${RUN_CONFIG_ARGS[@]}" --model "${model}" --base-url "${base_url}" --api-key-env "${api_key_env}" --shots "${SHOTS}"
}
run_model deepseek "${DEEPSEEK_MODEL:-deepseek-v4-flash}" "${DEEPSEEK_BASE_URL:-https://api.deepseek.com}" "${DEEPSEEK_API_KEY_ENV:-DEEPSEEK_API_KEY}"
run_model openai "${OPENAI_MODEL:-gpt-4o-mini}" "${OPENAI_BASE_URL:-https://api.openai.com/v1}" "${OPENAI_API_KEY_ENV:-OPENAI_API_KEY}"
run_model gemini "${GEMINI_MODEL:-gemini-2.5-flash}" "${GEMINI_BASE_URL:?Set GEMINI_BASE_URL to the OpenAI-compatible Gemini endpoint}" "${GEMINI_API_KEY_ENV:-GEMINI_API_KEY}"

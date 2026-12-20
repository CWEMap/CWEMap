set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export OUTPUT_ROOT="${OUTPUT_ROOT:-${ROOT_DIR}/results}"
PYTHON_BIN="${PYTHON:-python}"
DATASET="${DATASET:?Set DATASET to treevul or primevul}"
DATA_DIR="${DATA_DIR:?Set DATA_DIR to the original split directory}"
TAXONOMY_CSV="${TAXONOMY_CSV:?Set TAXONOMY_CSV to the frozen CWE CSV}"
ABSTRACTION_CLASSES_JSON="${ABSTRACTION_CLASSES_JSON:?Set ABSTRACTION_CLASSES_JSON to the original 13-class schema}"
MANIFEST_ARGS=()
if [[ -n "${BENCHMARK_MANIFEST:-}" ]]; then MANIFEST_ARGS+=(--benchmark-manifest "${BENCHMARK_MANIFEST}"); fi
if [[ -n "${RUN_CONFIG:-}" ]]; then MANIFEST_ARGS+=(--run-config "${RUN_CONFIG}"); fi
if [[ -z "${BENCHMARK_MANIFEST:-}" && -z "${RUN_CONFIG:-}" ]]; then
    printf '%s\n' 'Set BENCHMARK_MANIFEST or RUN_CONFIG before running the benchmarks' >&2
    exit 2
fi
"${PYTHON_BIN}" "${ROOT_DIR}/tools/preflight.py" --baseline all --dataset "${DATASET}" --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --abstraction-classes-json "${ABSTRACTION_CLASSES_JSON}" "${MANIFEST_ARGS[@]}" --require-cuda --require-api-key --api-key-env "${VULREAD_API_KEY_ENV:-DEEPSEEK_API_KEY}"
"${PYTHON_BIN}" "${ROOT_DIR}/tools/preflight.py" --baseline vanilla --require-api-key --api-key-env "${VANILLA_API_KEY_ENV:-DEEPSEEK_API_KEY}"
bash "${ROOT_DIR}/scripts/run_treevul.sh"
bash "${ROOT_DIR}/scripts/run_vpfinder.sh"
bash "${ROOT_DIR}/scripts/run_vanilla_llm.sh"
bash "${ROOT_DIR}/scripts/run_vulread.sh"

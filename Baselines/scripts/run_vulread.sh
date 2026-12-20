set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON:-python}"
DATASET="${DATASET:?Set DATASET to treevul or primevul}"
DATA_DIR="${DATA_DIR:?Set DATA_DIR to the original split directory}"
TAXONOMY_CSV="${TAXONOMY_CSV:?Set TAXONOMY_CSV to the frozen MITRE CWE View-1000 CSV}"
ABSTRACTION_CLASSES_JSON="${ABSTRACTION_CLASSES_JSON:?Set ABSTRACTION_CLASSES_JSON to the original 13-class VulReaD schema}"
OUTPUT_ROOT="${OUTPUT_ROOT:-${ROOT_DIR}/results}"
OUT_DIR="${OUTPUT_ROOT}/vulread"
PRICE_ARGS=()
if [[ -n "${VULREAD_INPUT_PRICE:-}" && -n "${VULREAD_OUTPUT_PRICE:-}" ]]; then PRICE_ARGS=(--input-price-per-million "${VULREAD_INPUT_PRICE}" --output-price-per-million "${VULREAD_OUTPUT_PRICE}"); fi
RUN_CONFIG_ARGS=()
if [[ -n "${BENCHMARK_MANIFEST:-}" ]]; then RUN_CONFIG_ARGS+=(--benchmark-manifest "${BENCHMARK_MANIFEST}"); fi
if [[ -n "${RUN_CONFIG:-}" ]]; then RUN_CONFIG_ARGS+=(--run-config "${RUN_CONFIG}"); fi
if [[ -z "${BENCHMARK_MANIFEST:-}" && -z "${RUN_CONFIG:-}" ]]; then
    printf '%s\n' 'Set BENCHMARK_MANIFEST to CWEMap benchmark_manifest.json or RUN_CONFIG to its run_config.json' >&2
    exit 2
fi
"${PYTHON_BIN}" "${ROOT_DIR}/tools/preflight.py" --baseline vulread --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --dataset "${DATASET}" "${RUN_CONFIG_ARGS[@]}" --abstraction-classes-json "${ABSTRACTION_CLASSES_JSON}" --require-api-key --api-key-env "${VULREAD_API_KEY_ENV:-DEEPSEEK_API_KEY}" --require-cuda
"${PYTHON_BIN}" "${ROOT_DIR}/vulread.py" prepare --out "${OUT_DIR}" --dataset "${DATASET}" --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --abstraction-classes-json "${ABSTRACTION_CLASSES_JSON}" "${RUN_CONFIG_ARGS[@]}"
"${PYTHON_BIN}" "${ROOT_DIR}/vulread.py" distill --out "${OUT_DIR}" --prepared-dir "${OUT_DIR}/prepared" --teacher-model "${VULREAD_TEACHER_MODEL:-deepseek-v4-flash}" --api-key-env "${VULREAD_API_KEY_ENV:-DEEPSEEK_API_KEY}" --api-base-url "${VULREAD_BASE_URL:-https://api.deepseek.com}" "${PRICE_ARGS[@]}"
"${PYTHON_BIN}" "${ROOT_DIR}/vulread.py" train --out "${OUT_DIR}" --student-model "${VULREAD_STUDENT_MODEL:-deepseek-ai/deepseek-coder-6.7b-instruct}" --epochs "${VULREAD_EPOCHS:-3}" --effective-batch-size "${VULREAD_EFFECTIVE_BATCH_SIZE:-64}" --per-device-batch-size "${VULREAD_PER_DEVICE_BATCH_SIZE:-1}"
if [[ "${VULREAD_TRAIN_ONLY:-0}" == "1" ]]; then
    "${PYTHON_BIN}" "${ROOT_DIR}/vulread.py" deployment-info --out "${OUT_DIR}"
    exit 0
fi
bash "${ROOT_DIR}/scripts/run_vulread_inference.sh"

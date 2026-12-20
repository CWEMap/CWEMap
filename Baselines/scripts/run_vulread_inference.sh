set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON:-python}"
OUT_DIR="${OUTPUT_ROOT:-${ROOT_DIR}/results}/vulread"
BACKEND="${VULREAD_INFERENCE_BACKEND:-local}"
EXTRA_ARGS=()
if [[ "${BACKEND}" == "api" ]]; then
    EXTRA_ARGS+=(--api-deployment-manifest "${VULREAD_DEPLOYMENT_MANIFEST:?Provide the deployed trained student manifest}")
    EXTRA_ARGS+=(--api-key-env "${VULREAD_STUDENT_API_KEY_ENV:-VULREAD_STUDENT_API_KEY}")
elif [[ "${BACKEND}" != "local" ]]; then
    printf '%s\n' 'VULREAD_INFERENCE_BACKEND must be local or api' >&2
    exit 2
fi
if [[ -n "${VULREAD_MODEL_CONTEXT_LIMIT:-}" ]]; then
    EXTRA_ARGS+=(--model-context-limit "${VULREAD_MODEL_CONTEXT_LIMIT}")
fi
for SPLIT in validation test; do
    "${PYTHON_BIN}" "${ROOT_DIR}/vulread.py" infer --out "${OUT_DIR}" --prepared-dir "${OUT_DIR}/prepared" --split "${SPLIT}" --student-model "${VULREAD_STUDENT_MODEL:-deepseek-ai/deepseek-coder-6.7b-instruct}" --inference-backend "${BACKEND}" --max-input-tokens "${VULREAD_MAX_INPUT_TOKENS:-14336}" --max-new-tokens "${VULREAD_MAX_NEW_TOKENS:-2048}" --max-inference-patch-chars "${VULREAD_MAX_INFERENCE_PATCH_CHARS:-64000}" --top-k "${VULREAD_TOP_K:-12}" "${EXTRA_ARGS[@]}"
done
"${PYTHON_BIN}" "${ROOT_DIR}/vulread.py" evaluate --out "${OUT_DIR}" --split test

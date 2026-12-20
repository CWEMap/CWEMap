set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON:-python}"
DATASET="${DATASET:?Set DATASET to treevul or primevul}"
DATA_DIR="${DATA_DIR:?Set DATA_DIR to the original split directory}"
TAXONOMY_CSV="${TAXONOMY_CSV:?Set TAXONOMY_CSV to the frozen MITRE CWE View-1000 CSV}"
OUTPUT_ROOT="${OUTPUT_ROOT:-${ROOT_DIR}/results}"
RUN_CONFIG_ARGS=()
if [[ -n "${BENCHMARK_MANIFEST:-}" ]]; then RUN_CONFIG_ARGS+=(--benchmark-manifest "${BENCHMARK_MANIFEST}"); fi
if [[ -n "${RUN_CONFIG:-}" ]]; then RUN_CONFIG_ARGS+=(--run-config "${RUN_CONFIG}"); fi
if [[ -z "${BENCHMARK_MANIFEST:-}" && -z "${RUN_CONFIG:-}" ]]; then
    printf '%s\n' 'Set BENCHMARK_MANIFEST to CWEMap benchmark_manifest.json or RUN_CONFIG to its run_config.json' >&2
    exit 2
fi
"${PYTHON_BIN}" "${ROOT_DIR}/tools/preflight.py" --baseline vpfinder --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --dataset "${DATASET}" "${RUN_CONFIG_ARGS[@]}"
"${PYTHON_BIN}" "${ROOT_DIR}/vpfinder.py" --dataset "${DATASET}" --data-dir "${DATA_DIR}" --taxonomy-csv "${TAXONOMY_CSV}" --out "${OUTPUT_ROOT}/vpfinder" "${RUN_CONFIG_ARGS[@]}" --epochs "${VPFINDER_EPOCHS:-10}"

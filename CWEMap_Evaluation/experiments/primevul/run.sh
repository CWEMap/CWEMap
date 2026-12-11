#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_ID="${RUN_ID:-primevul_$(date -u +%Y%m%dT%H%M%SZ)}"
exec bash "$ROOT/experiments/run_dataset.sh" primevul "$RUN_ID" "$@"

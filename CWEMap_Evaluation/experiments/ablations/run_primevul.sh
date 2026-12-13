#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_ID="${RUN_ID:-primevul_ablation_$(date -u +%Y%m%dT%H%M%SZ)}"
exec bash "$ROOT/experiments/run_ablation.sh" primevul "$RUN_ID" "$@"

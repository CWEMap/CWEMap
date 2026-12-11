#!/usr/bin/env bash
set -euo pipefail
: "${DATA_DIR:?Set DATA_DIR to prepared PrimeVul split files}"
: "${OUT_DIR:=./results/PrimeVul/primevul_$(date -u +%Y%m%dT%H%M%SZ)}"
exec bash scripts/run_cwemap_pipeline.sh "$@"

#!/usr/bin/env bash
set -euo pipefail
export DATASET=treevul
: "${DATA_DIR:?Set DATA_DIR to prepared TreeVul split files}"
: "${OUT_DIR:=./results/TreeVul/treevul_$(date -u +%Y%m%dT%H%M%SZ)}"
exec bash scripts/run_cwemap_pipeline.sh "$@"

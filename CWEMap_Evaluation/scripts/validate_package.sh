#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
sha256sum -c --quiet SHA256SUMS
"${PYTHON:-python}" -m compileall -q .
while IFS= read -r -d '' script; do bash -n "$script"; done < <(find scripts experiments -name '*.sh' -print0)
"${PYTHON:-python}" -m unittest discover -s tests -v
"${PYTHON:-python}" cwemap_pipeline.py --help >/dev/null
"${PYTHON:-python}" cwemap_component_ablation.py --help >/dev/null
printf '%s\n' 'Package validation completed.'

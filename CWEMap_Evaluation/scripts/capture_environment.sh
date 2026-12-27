#!/usr/bin/env bash
set -euo pipefail
OUT_DIR="${1:-./results/environment}"
mkdir -p "$OUT_DIR"
"${PYTHON:-python}" --version 2>&1 | tee "$OUT_DIR/python_version.txt"
"${PYTHON:-python}" -m pip freeze | sort > "$OUT_DIR/pip_freeze.txt"
if command -v conda >/dev/null 2>&1; then conda env export --no-builds > "$OUT_DIR/conda_environment.yml" || true; fi
"${PYTHON:-python}" - <<'PY' > "$OUT_DIR/runtime.json"
import json, platform, sys
p={"python":sys.version,"platform":platform.platform()}
try:
 import torch
 p.update(torch= torch.__version__, cuda=torch.version.cuda, cuda_available=torch.cuda.is_available(), devices=[torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())])
except Exception as e: p["torch_error"]=str(e)
print(json.dumps(p,indent=2))
PY
printf 'Environment captured in %s\n' "$OUT_DIR"

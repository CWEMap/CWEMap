#!/usr/bin/env python3
"""Audit provider-specific annotation-cache structure and evidence grounding."""
from __future__ import annotations
import argparse, csv, json, re, sys
from collections import Counter
from pathlib import Path

PHASES = {"before", "delta", "after"}
ROLES = {"untrusted_input", "validation_check", "control_predicate", "security_operation", "state", "output", "helper"}

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cache_dir", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--provider", choices=["openai", "deepseek", "any"], default="openai")
    args = ap.parse_args()
    if not args.cache_dir.is_dir():
        ap.error(f"Cache directory does not exist: {args.cache_dir}")
    rows=[]; counts=Counter()
    for path in sorted(args.cache_dir.glob("*.json")):
        try:
            data=json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            counts["invalid_json"] += 1
            rows.append({"file":path.name,"status":"INVALID_JSON","errors":str(exc),"annotations":0})
            continue
        if not isinstance(data,dict) or not isinstance(data.get("annotations"),list):
            counts["invalid_schema"] += 1
            rows.append({"file":path.name,"status":"INVALID_SCHEMA","errors":"missing annotations array","annotations":0})
            continue
        provenance=data.get("_cwemap_provenance",{})
        provider=provenance.get("provider","legacy_or_unknown") if isinstance(provenance,dict) else "legacy_or_unknown"
        if args.provider != "any" and provider not in {args.provider,"legacy_or_unknown"}:
            counts["wrong_provider"] += 1
            rows.append({"file":path.name,"provider":provider,"status":"WRONG_PROVIDER","errors":"provider mismatch","annotations":len(data["annotations"])})
            continue
        errors=[]
        if len(data["annotations"]) > 30: errors.append("more than 30 annotations")
        for i,item in enumerate(data["annotations"]):
            if not isinstance(item,dict): errors.append(f"annotation_{i}: not an object"); continue
            if item.get("phase") not in PHASES: errors.append(f"annotation_{i}: invalid phase")
            if item.get("role") not in ROLES: errors.append(f"annotation_{i}: invalid role")
            entity=item.get("entity"); evidence=item.get("evidence")
            if not isinstance(entity,str) or not entity.strip(): errors.append(f"annotation_{i}: missing entity")
            if not isinstance(evidence,str) or not evidence.strip(): errors.append(f"annotation_{i}: missing evidence")
            elif isinstance(entity,str) and entity.strip() and not re.search(r"(?<![A-Za-z0-9_$])"+re.escape(entity.strip())+r"(?![A-Za-z0-9_$])", evidence):
                errors.append(f"annotation_{i}: entity absent from evidence")
            if not isinstance(item.get("file_name"),str) or not item.get("file_name"):
                errors.append(f"annotation_{i}: missing file_name")
        status="VALID" if not errors else "INVALID_ANNOTATION"
        counts[status] += 1
        rows.append({"file":path.name,"provider":provider,"model":provenance.get("model") if isinstance(provenance,dict) else None,
                     "status":status,"errors":"; ".join(errors),"annotations":len(data["annotations"])})
    args.out.mkdir(parents=True,exist_ok=True)
    report={"cache_dir":str(args.cache_dir.resolve()),"provider_filter":args.provider,
            "files":len(rows),"counts":dict(counts),"valid":counts["VALID"],
            "invalid":sum(v for k,v in counts.items() if k != "VALID"),
            "note":"Entity-in-evidence is a lexical grounding check, not proof that evidence occurs in the original source diff."}
    (args.out/"annotation_cache_audit.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    with (args.out/"annotation_cache_audit.csv").open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=sorted({k for row in rows for k in row}) or ["file"])
        writer.writeheader(); writer.writerows(rows)
    print(json.dumps(report,indent=2))
    return 0 if report["invalid"] == 0 else 1

if __name__ == "__main__": raise SystemExit(main())

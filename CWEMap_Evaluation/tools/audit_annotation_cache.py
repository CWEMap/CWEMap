from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cwemap_pipeline import validate_triples, materialize_triple_graph, TRIPLE_SCHEMA_ID
from cwemap_approach import json_write


def main():
    ap = argparse.ArgumentParser(description="Validate phase-aware graph annotations")
    ap.add_argument("cache_dir", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--provider", choices=["openai", "deepseek", "gemini", "any"], default="any")
    args = ap.parse_args()
    if not args.cache_dir.is_dir():
        ap.error("Cache directory does not exist")
    rows = []
    for path in sorted(args.cache_dir.rglob("*.json")):
        row = {"file": str(path)}
        try:
            annotation = validate_triples(json.loads(path.read_text(encoding="utf-8")), strict=True)
            provenance = annotation.get("_provenance", {})
            if args.provider != "any" and provenance.get("provider") != args.provider:
                raise ValueError("Provider does not match selected provider")
            graph = materialize_triple_graph(annotation)
            row.update(status="VALID", nodes=graph.number_of_nodes(), edges=graph.number_of_edges(),
                       categories=dict(Counter(attrs["category"] for _, _, attrs in graph.edges(data=True))))
        except (ValueError, TypeError, KeyError) as exc:
            row.update(status="INVALID", detail=str(exc))
        rows.append(row)
    report = {"schema": TRIPLE_SCHEMA_ID, "count": len(rows),
              "valid": sum(row["status"] == "VALID" for row in rows), "entries": rows}
    json_write(args.out / "annotation_cache_audit.json", report)
    print(json.dumps({k: v for k, v in report.items() if k != "entries"}, indent=2))
    return 0 if rows and report["valid"] == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())

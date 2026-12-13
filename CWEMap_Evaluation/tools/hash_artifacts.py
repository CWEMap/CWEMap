#!/usr/bin/env python3
"""Create a SHA-256 inventory for a completed CWEMap run directory."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run_dir", type=Path)
    args = ap.parse_args()
    root = args.run_dir.resolve()
    if not root.is_dir():
        ap.error(f"Not a directory: {root}")
    target = root / "artifact_checksums.sha256"
    rows = []
    for path in sorted(p for p in root.rglob("*") if p.is_file() and p != target):
        h = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
                h.update(block)
        rows.append(f"{h.hexdigest()}  {path.relative_to(root).as_posix()}")
    target.write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"Wrote {len(rows)} artifact checksums to {target}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

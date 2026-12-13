"""Reproducibility utilities for CWEMap.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import platform
import random
import subprocess
import sys
from pathlib import Path
from typing import Any


def configure_determinism(seed: int) -> dict[str, Any]:
    """Seed available RNGs and configure conservative deterministic defaults.

    CUDA workspace configuration is set before torch is imported. PyTorch's
    deterministic-algorithm enforcement is deliberately not enabled globally:
    some supported kernels do not have deterministic implementations. The
    returned metadata makes the actual settings explicit.
    """
    os.environ.setdefault("PYTHONHASHSEED", str(seed))
    os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
    random.seed(seed)
    import numpy as np
    np.random.seed(seed)
    result: dict[str, Any] = {
        "seed": int(seed),
        "pythonhashseed_effective_for_new_processes": os.environ.get("PYTHONHASHSEED"),
        "cublas_workspace_config": os.environ.get("CUBLAS_WORKSPACE_CONFIG"),
        "python_random_seeded": True,
        "numpy_random_seeded": True,
        "torch_available": False,
    }
    try:
        import torch
        torch.manual_seed(seed)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(seed)
        if hasattr(torch.backends, "cudnn"):
            torch.backends.cudnn.deterministic = True
            torch.backends.cudnn.benchmark = False
        result.update({
            "torch_available": True,
            "torch_version": torch.__version__,
            "torch_seeded": True,
            "cuda_available": torch.cuda.is_available(),
            "cudnn_deterministic": getattr(torch.backends.cudnn, "deterministic", None),
            "cudnn_benchmark": getattr(torch.backends.cudnn, "benchmark", None),
            "deterministic_algorithms_enforced": torch.are_deterministic_algorithms_enabled(),
        })
    except ImportError:
        result["torch_seeded"] = False
    return result


def sha256_file(path: Path, chunk_size: int = 8 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def describe_path(value: str | Path | None, hash_directory: bool = True) -> dict[str, Any] | None:
    if value is None:
        return None
    p = Path(value).expanduser()
    item: dict[str, Any] = {"requested": str(value), "resolved": str(p.resolve()) if p.exists() else None,
                            "exists": p.exists()}
    if not p.exists():
        return item
    if p.is_file():
        item.update({"kind": "file", "size_bytes": p.stat().st_size, "sha256": sha256_file(p)})
    elif p.is_dir():
        item["kind"] = "directory"
        files = sorted(x for x in p.rglob("*") if x.is_file()) if hash_directory else []
        digest = hashlib.sha256()
        total = 0
        records = []
        for f in files:
            rel = f.relative_to(p).as_posix()
            size = f.stat().st_size
            file_hash = sha256_file(f)
            digest.update(rel.encode("utf-8")); digest.update(b"\0")
            digest.update(str(size).encode("ascii")); digest.update(b"\0")
            digest.update(file_hash.encode("ascii")); digest.update(b"\n")
            total += size
            records.append({"path": rel, "size_bytes": size, "sha256": file_hash})
        item.update({"file_count": len(files), "total_size_bytes": total,
                     "tree_sha256": digest.hexdigest() if hash_directory else None,
                     "files": records if hash_directory else "not_hashed"})
    return item


def git_revision(project_root: Path) -> dict[str, Any]:
    def run(args: list[str]) -> str | None:
        try:
            return subprocess.check_output(args, cwd=project_root, stderr=subprocess.DEVNULL,
                                           text=True).strip()
        except (OSError, subprocess.CalledProcessError):
            return None
    return {"commit": run(["git", "rev-parse", "HEAD"]),
            "working_tree_dirty": (run(["git", "status", "--porcelain"]) or "") != ""}


def environment_report() -> dict[str, Any]:
    packages = {}
    for name in ("numpy", "networkx", "scikit-learn", "torch", "transformers",
                 "tokenizers", "openpyxl", "PyYAML", "tree-sitter"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    try:
        import torch
        cuda = {"available": torch.cuda.is_available(),
                "version": torch.version.cuda,
                "devices": [torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())]}
    except ImportError:
        cuda = {"available": False, "version": None, "devices": []}
    return {"python": sys.version, "platform": platform.platform(),
            "machine": platform.machine(), "packages": packages, "cuda": cuda}


def write_preflight_manifest(out_dir: Path, project_root: Path, seed: int,
                             data_dir: Path, taxonomy_path: Path | None,
                             encoder: str, evidence_source: Path | None = None,
                             annotation_cache: Path | None = None,
                             dataset: str | None = None,
                             split_audit: dict[str, Any] | None = None,
                             reference_filter_audit: dict[str, Any] | None = None) -> Path:
    """Write a machine-readable input and environment manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    splits = {}
    for split in ("train_set.json", "validation_set.json", "test_set.json"):
        p = data_dir / split
        splits[split] = describe_path(p)
    source_files = []
    source_digest = hashlib.sha256()
    source_suffixes = {".py", ".yaml", ".yml", ".txt", ".md", ".sh"}
    for f in sorted(x for x in project_root.rglob("*") if x.is_file()
                    and x.suffix.lower() in source_suffixes
                    and not any(part in {".git", "__pycache__", ".venv", "results", "cache", "graph_cache"}
                                for part in x.relative_to(project_root).parts)):
        rel = f.relative_to(project_root).as_posix()
        file_hash = sha256_file(f)
        source_digest.update(rel.encode("utf-8")); source_digest.update(b"\0")
        source_digest.update(file_hash.encode("ascii")); source_digest.update(b"\n")
        source_files.append({"path": rel, "sha256": file_hash, "size_bytes": f.stat().st_size})
    manifest = {
        "manifest_schema": "cwemap-reproducibility-manifest-v1",
        "seed_and_rng": configure_determinism(seed),
        "source": {"project_root": str(project_root.resolve()), **git_revision(project_root),
                   "source_tree_sha256": source_digest.hexdigest(), "source_files": source_files},
        "inputs": {
            "dataset": dataset,
            "dataset_split_integrity_audit": split_audit,
            "training_reference_filter_audit": reference_filter_audit,
            "dataset_directory": str(data_dir.resolve()), "dataset_splits": splits,
            "taxonomy": describe_path(taxonomy_path),
            "encoder": describe_path(encoder),
            "saved_evidence": describe_path(evidence_source, hash_directory=True),
            "annotation_cache": describe_path(annotation_cache, hash_directory=True),
        },
        "environment": environment_report(),
    }
    target = out_dir / "reproducibility_manifest.json"
    target.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target

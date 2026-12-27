from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cwemap_approach as core
from split_integrity import canonicalize_repository, normalize_commit_id, prepare_partition_rows, FULL_SHA1_RE

SPLITS = ("train", "validation", "test")
CVE = re.compile(r"^CVE-\d{4}-\d+$", re.I)


def exact_commit_reference(url):
    parsed = urlsplit(str(url).strip())
    match = re.fullmatch(r"(.+?)/(?:-/)?commit/([a-fA-F0-9]{40})/?", parsed.path)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc or not match:
        return None
    repo = canonicalize_repository(urlunsplit((parsed.scheme, parsed.netloc, match.group(1), "", "")))
    return repo, match.group(2).lower()


def cves(row):
    value = row.get("cve_ids", row.get("cve_id", row.get("cve", [])))
    values = value if isinstance(value, list) else [value]
    return {str(x).strip().upper() for x in values if CVE.fullmatch(str(x).strip())}


def normalize_rows(rows):
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Function records must be JSON objects")
        repo = canonicalize_repository(row.get("repo") or row.get("repository_url") or row.get("repository"))
        sha = normalize_commit_id(row.get("commit_id") or row.get("commit_hash") or row.get("commit"))
        reference = exact_commit_reference(row.get("commit_url", ""))
        if reference:
            if repo and sha and (repo, sha) != reference:
                raise ValueError("Commit URL conflicts with repository or SHA")
            repo, sha = reference
        if not repo or not FULL_SHA1_RE.fullmatch(sha):
            raise ValueError("Each function record requires a canonical repository and full commit SHA")
        item = dict(row, repo=repo, commit_id=sha, cve_ids=sorted(cves(row)),
                    REM_DIFF=row.get("REM_DIFF", row.get("before", "")),
                    ADD_DIFF=row.get("ADD_DIFF", row.get("after", "")),
                    method_context=row.get("method_context", row.get("context", "")))
        normalized.append(item)
    return normalized


def prepare(raw, advisory_rows, taxonomy):
    evidence = defaultdict(set)
    for row in advisory_rows:
        link = exact_commit_reference(row.get("commit_url", ""))
        path = core.cwe_path(row)
        if link and len(path) == 3 and core._valid_hierarchical_path(path, taxonomy, 3):
            for cve in cves(row):
                evidence[(link, cve)].add(path)
    eligible, split_audit, reference_audit = prepare_partition_rows(
        {name: normalize_rows(raw[name]) for name in SPLITS}, "primevul")
    output = {}
    audit = {}
    for name, rows in eligible.items():
        groups = defaultdict(list)
        for row in rows:
            groups[(row["repo"], row["commit_id"])].append(row)
        output[name] = []
        audit[name] = {"accepted": [], "excluded": {}}
        for key, group in sorted(groups.items()):
            ids = set().union(*(cves(row) for row in group))
            verified = {cve: evidence[(key, cve)] for cve in ids if evidence.get((key, cve))}
            paths = set().union(*verified.values()) if verified else set()
            annotated = {core.cwe_path(row) for row in group if row.get("path_list")}
            identifier = "::".join(key)
            if len(paths) != 1 or (annotated and annotated != paths):
                audit[name]["excluded"][identifier] = "unverified_or_inconsistent_advisory_path"
                continue
            path = next(iter(paths))
            if not any(core.code_join(row["REM_DIFF"]).strip() or core.code_join(row["ADD_DIFF"]).strip() for row in group):
                audit[name]["excluded"][identifier] = "missing_paired_patch_context"
                continue
            for row in group:
                output[name].append(dict(row, path_list=list(path), verified_cve_ids=sorted(verified)))
            audit[name]["accepted"].append({"key": identifier, "cve_ids": sorted(verified), "path": list(path)})
    return output, {"partition_audit": split_audit, "reference_filter_audit": reference_audit, "groups": audit}


def main():
    ap = argparse.ArgumentParser(description="Prepare commit-level PrimeVul partitions using exact advisory commit references")
    ap.add_argument("--train", type=Path, required=True)
    ap.add_argument("--validation", type=Path, required=True)
    ap.add_argument("--test", type=Path, required=True)
    ap.add_argument("--advisories", type=Path, required=True)
    ap.add_argument("--taxonomy-csv", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    if args.out.exists() and any(args.out.iterdir()):
        ap.error("Output directory must be new or empty")
    taxonomy = core.Taxonomy([], taxonomy_csv=args.taxonomy_csv)
    raw = {name: core.read_rows(getattr(args, name)) for name in SPLITS}
    output, audit = prepare(raw, core.read_rows(args.advisories), taxonomy)
    if any(not rows for rows in output.values()):
        raise ValueError("An eligible partition is empty; check advisory references and paired patch context")
    args.out.mkdir(parents=True, exist_ok=True)
    for name, rows in output.items():
        core.json_write(args.out / f"{name}_set.json", rows)
    from reproducibility import sha256_file
    audit["source_sha256"] = {name: sha256_file(getattr(args, name)) for name in (*SPLITS, "advisories", "taxonomy_csv")}
    core.json_write(args.out / "preparation_manifest.json", audit)


if __name__ == "__main__":
    main()

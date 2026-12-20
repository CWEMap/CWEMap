from __future__ import annotations

import math
import re
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit


DATASET_SPLIT_POLICIES = {
    "treevul": {
        "dataset": "TreeVul",
        "partition_source": "original TreeVul partitions",
        "partitioning": "stratified_random",
        "unit": "commit",
        "ratio": "8:1:1",
        "repository_disjoint": False,
        "commit_grouping": "canonical_repository_and_commit_id",
    },
    "primevul": {
        "dataset": "PrimeVul",
        "partition_source": "original PrimeVul partitions",
        "partitioning": "chronological_by_originating_commit_date",
        "unit": "function_records_grouped_to_commit",
        "ratio": "80:10:10",
        "repository_disjoint": False,
        "commit_grouping": "canonical_repository_and_full_40_character_commit_sha",
        "canonical_repository_url_required": True,
        "full_commit_sha_required": True,
    },
}

SPLIT_NAMES = ("train", "validation", "test")
SPLIT_PAIRS = (
    ("train", "validation"),
    ("train", "test"),
    ("validation", "test"),
)
FULL_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")


def canonicalize_repository(value: object) -> str:
    """Normalize common Git remote aliases without merging distinct hosts.

    GitHub repository URLs are case-normalized because owner/repository names
    are case-insensitive there. For other hosts, path case is preserved.
    Opaque repository identifiers (used by some TreeVul exports) are retained.
    """
    raw = str(value or "").strip()
    if not raw:
        return ""

                                                                          
    if "://" not in raw:
        scp_match = re.match(r"^(?:[^@/]+@)?([^:/\s]+):(.+)$", raw)
        if scp_match:
            host, path = scp_match.groups()
            raw = f"https://{host}/{path}"
        elif raw.lower().startswith(("github.com/", "www.github.com/")):
            raw = "https://" + raw

    if "://" not in raw:
        normalized = raw.replace("\\", "/").rstrip("/")
        if normalized.lower().endswith(".git"):
            normalized = normalized[:-4]
        return normalized

    parsed = urlsplit(raw)
    host = (parsed.hostname or "").lower()
    if not host:
        return raw.rstrip("/")

    if host == "www.github.com":
        host = "github.com"

    port = parsed.port
    if port and port not in {80, 443, 22}:
        netloc = f"{host}:{port}"
    else:
        netloc = host

    path = unquote(parsed.path or "").replace("\\", "/")
    path = re.sub(r"/+", "/", path).rstrip("/")
    if path.lower().endswith(".git"):
        path = path[:-4]
    if host == "github.com":
        path = path.lower()

    return f"https://{netloc}{path}"




def is_canonical_repository_url(value: object) -> bool:
    """Whether a repository value resolves to an HTTPS host/repository URL."""
    canonical = canonicalize_repository(value)
    parsed = urlsplit(canonical)
    path_parts = [part for part in parsed.path.split("/") if part]
    return parsed.scheme == "https" and bool(parsed.netloc) and len(path_parts) >= 2

def normalize_commit_id(value: object) -> str:
    """Normalize commit identifiers for stable identity comparisons."""
    return str(value or "").strip().lower()


def commit_identity(repository: object, commit_id: object) -> tuple[str, str]:
    """Return the canonical (repository URL, commit identifier) identity."""
    return canonicalize_repository(repository), normalize_commit_id(commit_id)


def commit_key(repository: object, commit_id: object) -> str:
    """Stable serialized commit key used by grouping, manifests, and caches."""
    repo, commit = commit_identity(repository, commit_id)
    if not repo or not commit:
        return ""
    return f"{repo}::{commit}"


def dataset_split_policy(dataset: str) -> dict:
    key = str(dataset or "").strip().lower()
    if key not in DATASET_SPLIT_POLICIES:
        raise ValueError(f"dataset must be one of {sorted(DATASET_SPLIT_POLICIES)}")
    return dict(DATASET_SPLIT_POLICIES[key])


def _parse_commit_date(value: object) -> float | None:
    """Parse common PrimeVul commit-date values into UTC epoch seconds."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        return number if math.isfinite(number) else None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        numeric = float(raw)
        return numeric if math.isfinite(numeric) else None
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def audit_split_integrity(split_rows: dict[str, list[dict]], dataset: str, strict: bool = True) -> dict:
    """Audit commit identity isolation and report (but permit) repo overlap.

    A commit is identified by its canonical repository URL and commit ID.
    Multiple file/function records with the same identity are expected and are
    grouped downstream. The same identity may not occur in different splits.
    Repository overlap is descriptive, not a failure condition.
    """
    policy = dataset_split_policy(dataset)
    canonical_keys: dict[str, set[tuple[str, str]]] = {}
    repositories: dict[str, set[str]] = {}
    shas: dict[str, set[str]] = {}
    record_counts: dict[str, int] = {}
    duplicate_record_counts: dict[str, int] = {}
    missing_examples: list[dict] = []
    invalid_sha_examples: list[dict] = []
    invalid_repository_examples: list[dict] = []
    canonical_rows: dict[str, list[tuple[tuple[str, str], dict]]] = {}

    for split_name in SPLIT_NAMES:
        rows = split_rows.get(split_name)
        if not isinstance(rows, list):
            raise ValueError(f"Missing or invalid {split_name} split records")
        keys: set[tuple[str, str]] = set()
        repos: set[str] = set()
        split_shas: set[str] = set()
        split_canonical_rows: list[tuple[tuple[str, str], dict]] = []
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                missing_examples.append({"split": split_name, "index": index,
                                         "reason": "record_not_object"})
                continue
            repo, commit = commit_identity(row.get("repo"), row.get("commit_id"))
            if not repo or not commit:
                missing_examples.append({"split": split_name, "index": index,
                                         "has_repository": bool(repo),
                                         "has_commit_id": bool(commit)})
                continue
            if dataset.lower() == "primevul":
                if not is_canonical_repository_url(row.get("repo")):
                    invalid_repository_examples.append({
                        "split": split_name, "index": index, "repo": str(row.get("repo", ""))})
                if not FULL_SHA1_RE.fullmatch(commit):
                    invalid_sha_examples.append({"split": split_name, "index": index,
                                                 "commit_id": commit})
            identity = (repo, commit)
            keys.add(identity)
            repos.add(repo)
            split_shas.add(commit)
            split_canonical_rows.append((identity, row))

        canonical_keys[split_name] = keys
        canonical_rows[split_name] = split_canonical_rows
        repositories[split_name] = repos
        shas[split_name] = split_shas
        record_counts[split_name] = len(rows)
        duplicate_record_counts[split_name] = len(rows) - len(keys)

    if missing_examples:
        raise ValueError(
            "Dataset split records require non-empty repository and commit_id fields; "
            f"examples: {missing_examples[:10]}"
        )
    if invalid_repository_examples:
        raise ValueError(
            "PrimeVul requires canonicalizable repository URLs with a host and "
            "repository path; examples: " f"{invalid_repository_examples[:10]}"
        )
    if invalid_sha_examples:
        raise ValueError(
            "PrimeVul requires full 40-character hexadecimal Git commit SHAs; "
            f"examples: {invalid_sha_examples[:10]}"
        )

    chronology_validation = {"status": "not_applicable", "date_field": None}
    if dataset.lower() == "primevul":
        candidate_date_fields = ("commit_date", "commit_timestamp", "commit_time")
        date_field = next(
            (field for field in candidate_date_fields
             if any(row.get(field) not in (None, "") for name in SPLIT_NAMES
                    for _identity, row in canonical_rows[name])),
            None,
        )
        if date_field is None:
            chronology_validation = {
                "status": "not_verified_no_commit_date_field",
                "date_field": None,
                "note": "The supplied partition files do not expose a recognized commit-date field.",
            }
        else:
            split_dates: dict[str, list[float]] = {name: [] for name in SPLIT_NAMES}
            date_by_identity: dict[tuple[str, str], set[float]] = defaultdict(set)
            missing_dates = []
            invalid_dates = []
            for split_name in SPLIT_NAMES:
                for identity, row in canonical_rows[split_name]:
                    parsed_date = _parse_commit_date(row.get(date_field))
                    if parsed_date is None:
                        if row.get(date_field) in (None, ""):
                            missing_dates.append({"split": split_name, "commit": f"{identity[0]}::{identity[1]}"})
                        else:
                            invalid_dates.append({"split": split_name, "value": str(row.get(date_field))})
                        continue
                    split_dates[split_name].append(parsed_date)
                    date_by_identity[identity].add(parsed_date)
            inconsistent_commit_dates = [
                {"commit": f"{identity[0]}::{identity[1]}", "dates": sorted(values)}
                for identity, values in date_by_identity.items() if len(values) > 1
            ]
            if invalid_dates or inconsistent_commit_dates:
                raise ValueError(
                    "PrimeVul commit-date metadata is malformed or inconsistent; "
                    f"invalid={invalid_dates[:5]}, inconsistent={inconsistent_commit_dates[:5]}"
                )
            if missing_dates:
                chronology_validation = {
                    "status": "incomplete_missing_commit_dates",
                    "date_field": date_field,
                    "missing_record_count": len(missing_dates),
                    "missing_examples": missing_dates[:10],
                }
            elif any(not split_dates[name] for name in SPLIT_NAMES):
                chronology_validation = {
                    "status": "incomplete_empty_partition",
                    "date_field": date_field,
                }
            else:
                max_train = max(split_dates["train"])
                min_validation = min(split_dates["validation"])
                max_validation = max(split_dates["validation"])
                min_test = min(split_dates["test"])
                if max_train > min_validation or max_validation > min_test:
                    raise ValueError(
                        "PrimeVul commit dates are not chronologically ordered across "
                        f"partitions ({date_field}): max_train={max_train}, "
                        f"min_validation={min_validation}, max_validation={max_validation}, "
                        f"min_test={min_test}"
                    )
                chronology_validation = {
                    "status": "verified",
                    "date_field": date_field,
                    "max_training_date_epoch": max_train,
                    "min_validation_date_epoch": min_validation,
                    "max_validation_date_epoch": max_validation,
                    "min_test_date_epoch": min_test,
                }

    commit_identity_overlap = {}
    for left, right in SPLIT_PAIRS:
        overlap = canonical_keys[left] & canonical_keys[right]
        commit_identity_overlap[f"{left}_{right}"] = {
            "count": len(overlap),
            "examples": [f"{repo}::{commit}" for repo, commit in sorted(overlap)[:20]],
        }

    nonempty_commit_overlap = {
        name: details for name, details in commit_identity_overlap.items()
        if details["count"]
    }
    if nonempty_commit_overlap and strict:
        raise ValueError(
            "The same canonical (repository, commit) identity occurs in multiple "
            f"dataset partitions; keep every record for a commit in one split: "
            f"{nonempty_commit_overlap}"
        )

    repository_overlap = {}
    for left, right in SPLIT_PAIRS:
        overlap = repositories[left] & repositories[right]
        repository_overlap[f"{left}_{right}"] = {
            "count": len(overlap),
            "examples": sorted(overlap)[:20],
        }

                                                                           
                                                                                  
    sha_cross_repository = {}
    for left, right in SPLIT_PAIRS:
        shared_shas = shas[left] & shas[right]
        left_repos_by_sha: dict[str, set[str]] = defaultdict(set)
        right_repos_by_sha: dict[str, set[str]] = defaultdict(set)
        for repo, commit in canonical_keys[left]:
            left_repos_by_sha[commit].add(repo)
        for repo, commit in canonical_keys[right]:
            right_repos_by_sha[commit].add(repo)
        different_repo_shas = sorted(
            sha for sha in shared_shas
            if not (left_repos_by_sha[sha] & right_repos_by_sha[sha])
        )
        if different_repo_shas:
            sha_cross_repository[f"{left}_{right}"] = {
                "count": len(different_repo_shas),
                "examples": different_repo_shas[:20],
                "interpretation": (
                    "same SHA appears across partitions under different repository "
                    "identities; reported separately. Training/target SHA overlap "
                    "is removed from the reference pool; validation/test SHA overlap "
                    "is rejected by filter_training_references_by_sha()."
                ),
            }

    return {
        "dataset": policy["dataset"],
        "policy": policy,
        "input_partitions_reused_as_provided": True,
        "pipeline_regenerates_or_rebalances_partitions": False,
        "repository_disjoint_required": False,
        "repository_counts": {name: len(repositories[name]) for name in SPLIT_NAMES},
        "repository_overlap": repository_overlap,
        "commit_identity_counts": {name: len(canonical_keys[name]) for name in SPLIT_NAMES},
        "commit_identity_overlap": commit_identity_overlap,
        "commit_identity_disjoint": not bool(nonempty_commit_overlap),
        "same_sha_different_repository_cross_split": sha_cross_repository,
        "chronology_validation": chronology_validation,
        "record_counts": record_counts,
        "additional_file_function_records_grouped": duplicate_record_counts,
        "reference_pool": "training_partition_only",
        "validation_and_test_used_as_references": False,
        "commit_identity_definition": "(canonical_repository_url, normalized_commit_id)",
    }



def filter_training_references_by_sha(
    train_rows: list[dict],
    validation_rows: list[dict],
    test_rows: list[dict],
) -> tuple[list[dict], dict]:
    """Exclude training reference records whose commit ID occurs in val/test.

    The comparison is commit-ID/SHA based across repositories. Repository
    overlap itself is allowed; this separate guard prevents a training
    reference from reproducing a validation/test commit under another remote.
    Validation/test SHA overlap is rejected because the same commit must not be
    evaluated in both target partitions.
    """
    def sha_set(rows: list[dict]) -> set[str]:
        return {
            normalize_commit_id(row.get("commit_id"))
            for row in rows
            if isinstance(row, dict) and normalize_commit_id(row.get("commit_id"))
        }

    validation_shas = sha_set(validation_rows)
    test_shas = sha_set(test_rows)
    shared_validation_test = validation_shas & test_shas
    if shared_validation_test:
        raise ValueError(
            "The same commit SHA occurs in validation and test partitions; "
            "this would duplicate an evaluation target across splits. "
            f"Examples: {sorted(shared_validation_test)[:10]}"
        )

    target_shas = validation_shas | test_shas
    training_shas = sha_set(train_rows)
    removed_shas = training_shas & target_shas
    filtered_rows = [
        row for row in train_rows
        if normalize_commit_id(row.get("commit_id")) not in removed_shas
    ]

    def unique_commit_keys(rows: list[dict]) -> set[str]:
        return {
            commit_key(row.get("repo"), row.get("commit_id"))
            for row in rows
            if isinstance(row, dict)
        } - {""}

    before_keys = unique_commit_keys(train_rows)
    after_keys = unique_commit_keys(filtered_rows)
    removed_keys = before_keys - after_keys
    audit = {
        "rule": (
            "exclude every training reference record whose normalized commit_id "
            "occurs in validation or test; comparison is global across repositories"
        ),
        "comparison_scope": "normalized_commit_id_across_repositories",
        "training_records_before": len(train_rows),
        "training_records_after": len(filtered_rows),
        "training_reference_records_removed": len(train_rows) - len(filtered_rows),
        "training_commit_keys_before": len(before_keys),
        "training_commit_keys_after": len(after_keys),
        "training_commit_keys_removed": len(removed_keys),
        "training_commit_shas_removed": len(removed_shas),
        "removed_sha_examples": sorted(removed_shas)[:20],
        "validation_unique_commit_shas": len(validation_shas),
        "test_unique_commit_shas": len(test_shas),
        "validation_test_shared_sha_count": 0,
        "reference_pool_after_filter": "training_partition_only",
        "repository_disjoint_required": False,
    }
    return filtered_rows, audit


def prepare_partition_rows(raw, dataset):
    """Preserve original memberships; remove cross-partition groups and training SHA overlaps."""
    memberships = defaultdict(set)
    for split in SPLIT_NAMES:
        for row in raw[split]:
            if not isinstance(row, dict) or not all(commit_identity(row.get("repo"), row.get("commit_id"))):
                raise ValueError(f"{split}: records must have repository and commit identity")
            memberships[commit_identity(row.get("repo"), row.get("commit_id"))].add(split)
    conflicts = {key for key, splits in memberships.items() if len(splits) > 1}
    filtered = {name: [row for row in raw[name] if commit_identity(row.get("repo"), row.get("commit_id")) not in conflicts] for name in SPLIT_NAMES}
    shas = lambda rows: {normalize_commit_id(row.get("commit_id")) for row in rows}
    shared = shas(filtered["validation"]) & shas(filtered["test"])
    for split in ("validation", "test"):
        filtered[split] = [row for row in filtered[split] if normalize_commit_id(row.get("commit_id")) not in shared]
    target_shas = shas(raw["validation"]) | shas(raw["test"])
    train_before = filtered["train"]
    train_after = [row for row in train_before if normalize_commit_id(row.get("commit_id")) not in target_shas]
    removed = shas(train_before) - shas(train_after)
    reference = dict(
        rule="exclude training SHA occurring in original validation or test",
        training_records_before=len(raw["train"]),
        training_records_after=len(train_after),
        training_reference_records_removed=len(raw["train"]) - len(train_after),
        training_commit_shas_removed=len(shas(raw["train"]) - shas(train_after)),
        removed_sha_examples=sorted(removed)[:20],
        conflicting_partition_groups_excluded=len(conflicts),
        validation_test_shared_sha_groups_excluded=len(shared),
        repository_disjoint_required=False)
    filtered["train"] = train_after
    audit = audit_split_integrity(filtered, dataset)
    audit["original_record_counts"] = {name: len(raw[name]) for name in SPLIT_NAMES}
    audit["original_repository_counts"] = {name: len({canonicalize_repository(row.get("repo")) for row in raw[name]}) for name in SPLIT_NAMES}
    audit["excluded_cross_partition_commit_keys"] = sorted(f"{repo}::{sha}" for repo, sha in conflicts)
    audit["excluded_shared_validation_test_shas"] = sorted(shared)
    audit["eligible_record_counts"] = {name: len(filtered[name]) for name in SPLIT_NAMES}
    return filtered, audit, reference

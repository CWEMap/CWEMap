                      
"""
Runs exactly three variants while keeping PGC and the input splits fixed:
  W/O PVR: semantic-only retrieval; PGC + SEA + HTR retained.
  W/O SEA: disable TCPEA + NERP; HTR uses PVR scores and CWE paths only.
  W/O HTR: flat NERP-weighted historical CWE-path voting.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import numpy as np

import cwemap_approach as core
import cwemap_pipeline as engine


def _load_protocol(base_run_dir: Path):
    config_path = base_run_dir / "run_config.json"
    if not config_path.is_file():
        raise FileNotFoundError(f"Base full-run configuration not found: {config_path}")
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if config.get("profile") != "cwemap_pipeline":
        raise ValueError("A completed manuscript-aligned full-pipeline run is required")
    expected = config.get("source_sha256", {})
    current_engine = engine._sha(Path(engine.__file__).read_bytes())
    current_core = engine._sha(Path(core.__file__).read_bytes())
    current_split_integrity = engine._sha(
        Path(engine.__file__).with_name("split_integrity.py").read_bytes())
    if (expected.get("cwemap_pipeline.py") != current_engine
            or expected.get("cwemap_approach.py") != current_core
            or expected.get("split_integrity.py") != current_split_integrity
            or any(expected.get(name) != engine._sha(Path(engine.__file__).with_name(name).read_bytes())
                   for name in ("pgc_schema.py", "semantic_matching.py"))):
        raise ValueError("The full-run source fingerprints do not match the current source files")
    for name in ("validation_metrics.json", "test_metrics.json", "manifest.json", "metrics.json"):
        if not (base_run_dir / name).is_file():
            raise FileNotFoundError(f"Base full-run artifact missing: {base_run_dir / name}")
    base_manifest = json.loads((base_run_dir / "manifest.json").read_text(encoding="utf-8"))
    for relative_path, expected_sha in base_manifest.get("artifacts", {}).items():
        artifact = base_run_dir / relative_path
        if not artifact.is_file():
            raise FileNotFoundError(f"Base-run manifest artifact is missing: {artifact}")
        actual_sha = engine._sha(artifact.read_bytes())
        if actual_sha != expected_sha:
            raise ValueError(f"Base-run artifact checksum mismatch: {relative_path}")
    return config


def _prepare_splits(config, data_dir: Path, taxonomy_csv: Path, encoder_dir: Path):
    for filename, expected in config["input_sha256"].items():
        actual = engine._sha((data_dir / filename).read_bytes())
        if actual != expected:
            raise ValueError(f"Dataset checksum mismatch for {filename}: base run={expected}, current={actual}")
    if engine._sha(taxonomy_csv.read_bytes()) != config["taxonomy_csv_sha256"]:
        raise ValueError("Frozen CWE taxonomy CSV checksum differs from the full run")
    encoder_sha = engine._sha({p.relative_to(encoder_dir).as_posix(): engine._sha(p.read_bytes())
                               for p in sorted(encoder_dir.rglob("*")) if p.is_file()})
    if encoder_sha != config["encoder_snapshot_sha256"]:
        raise ValueError("Code encoder snapshot checksum differs from the full run")

    raw = {name: core.read_rows(data_dir / f"{name}_set.json") for name in ("train", "validation", "test")}
    eligible, split_audit, reference_filter_audit = engine.prepare_partition_rows(raw, config["dataset"])
    if split_audit != config.get("split_integrity_audit"):
        raise ValueError("Dataset split audit differs from the completed full run")
    if reference_filter_audit != config.get("reference_filter_audit"):
        raise ValueError("Training-reference SHA filter differs from the completed full run")
    taxonomy = core.Taxonomy([], taxonomy_csv=taxonomy_csv)
    taxonomy.source = "external_frozen_mitre_cwe_view_1000_no_training_augmentation"
    sizes = {name: len(config["split_keys"][name]) for name in ("train", "validation", "test")}
    used = set()
    selected = {name: core.pick_patches(eligible[name], name, sizes[name], config["seed"] + i, used,
                    required_depth=config["max_cwe_depth"], taxonomy=taxonomy)
                for i, name in enumerate(("train", "validation", "test"))}
    train, val, test = (selected[name] for name in ("train", "validation", "test"))
    actual_keys = {"train": [p.key for p in train],
                   "validation": [p.key for p in val],
                   "test": [p.key for p in test]}
    if actual_keys != config["split_keys"]:
        raise ValueError("Reconstructed train/validation/test patch keys differ from the full run")
    taxonomy_audit = engine.validate_frozen_taxonomy_paths(
        {"train": train, "validation": val}, taxonomy)
    return train, val, test, taxonomy, split_audit, reference_filter_audit, taxonomy_audit


def _serialize_rows(patches, train, retriever, extractor, encoder, taxonomy,
                    reference_paths, args, variant, out_dir, split):
    rows = []
    for index, patch in enumerate(patches, 1):
        before = extractor.usage_snapshot()
        started = time.perf_counter()
        result = engine.run_patch(patch, train, retriever, extractor, encoder,
                                  taxonomy, reference_paths, args, variant)
        elapsed = time.perf_counter() - started
        after = extractor.usage_snapshot()
        pred = result["prediction"]
        token_delta = {key: after[key] - before[key]
                       for key in after if key.endswith("tokens") or key in {"cache_hits", "api_calls"}}
        rows.append({
            "key": patch.key,
            "prediction": pred.get("path", []),
            "status": pred.get("status"),
            "confidence": pred.get("confidence"),
            "confidence_components": pred.get("confidence_components", {}),
            "elapsed_seconds": elapsed,
            "token_usage": token_delta,
            "evidence": [engine.serialize_evidence_record(e) for e in result["evidence"]],
            "retrieved": result["retrieved"],
            "target_graph_summary": {
                "nodes": result["target_graph"].number_of_nodes(),
                "edges": result["target_graph"].number_of_edges(),
                "core_nodes": result["target_core"].number_of_nodes(),
                "core_edges": result["target_core"].number_of_edges(),
                "pgc_schema": result["target_graph"].graph.get("schema"),
            },
            "tcpea_diagnostics": result["tcpea_diagnostics"],
            "target_triple_cache": result["target_triples"].get("_provenance", {}),
            "reference_triple_caches": result["reference_triple_provenance"],
        })
        print(f"[{variant} {split} {index}/{len(patches)}] {patch.key} -> {pred.get('path', [])}", flush=True)
        (out_dir / f"{split}_predictions_raw.json").write_text(
            json.dumps(rows, indent=2), encoding="utf-8")
    return rows


def _finalize(rows, variant, taxonomy, reference_paths, args):
    final = []
    for row in rows:
        updated = dict(row)
        if variant == "without_htr":
                                                                              
            updated["confidence"] = None
            updated["confidence_components"] = {}
        else:
            if variant == "without_sea":
                decoded = engine.htr_decode(
                    row["evidence"], reference_paths, taxonomy,
                    beam=args.beam, weights=(1.0, 0.0, 0.0),
                    max_depth=args.max_cwe_depth, score_field="pvr_score",
                    use_coverage=False, use_alignment=False,
                    confidence_weights=args.confidence_weights)
            else:
                decoded = engine.htr_decode(
                    row["evidence"], reference_paths, taxonomy,
                    beam=args.beam, weights=args.htr_weights,
                    max_depth=args.max_cwe_depth,
                    confidence_weights=args.confidence_weights)
            updated["prediction"] = decoded.get("path", [])
            updated["status"] = decoded.get("status")
            updated["confidence"] = decoded.get("confidence")
            updated["confidence_components"] = decoded.get("confidence_components", {})
            updated["htr_ranking"] = decoded.get("ranking", [])
        final.append(updated)
    return final


def main():
    parser = argparse.ArgumentParser(description="Run separate paper-defined CWEMap component ablations")
    parser.add_argument("--base-run-dir", type=Path, required=True,
                        help="Completed full-pipeline output directory")
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--taxonomy-csv", type=Path, required=True)
    parser.add_argument("--encoder", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--device", default="auto")
    parser.add_argument("--allow-api", action="store_true",
                        help="Permit generation of missing target/reference triple-cache entries")
    args_cli = parser.parse_args()
    if args_cli.out.exists() and any(args_cli.out.iterdir()):
        parser.error("--out must be a new or empty directory")
    if not args_cli.encoder.is_dir() or not args_cli.taxonomy_csv.is_file():
        parser.error("--encoder and --taxonomy-csv must point to existing local artifacts")
    args_cli.out.mkdir(parents=True, exist_ok=True)

    config = _load_protocol(args_cli.base_run_dir)
    train, val, test, taxonomy, split_audit, reference_filter_audit, taxonomy_audit = _prepare_splits(
        config, args_cli.data_dir, args_cli.taxonomy_csv, args_cli.encoder)
    test_queries = [core.Patch(key=p.key, repo=p.repo, commit_id=p.commit_id,
                               file_name=p.file_name, before=p.before, after=p.after,
                               label=(), split=p.split, method_context=p.method_context,
                               files=p.files) for p in test]
    cache_dir = args_cli.cache_dir or Path(config["cache_dir"])
    extractor = engine.TripleExtractor(config["backend"], config["model"],
                                       cache_dir, cache_only=not args_cli.allow_api)
    encoder = core.FrozenEncoder(args_cli.encoder, args_cli.device)
    retriever = engine.CWEMapRetriever(train, val + test_queries, encoder)
    reference_paths = {patch.key: patch.label for patch in train}

    run_args = SimpleNamespace(
        seed=config["seed"], top_k=config["top_k"],
        pvr_weights=tuple(config["selected_pvr_weights"]),
        relation_threshold=config["relation_threshold"],
        search_budget=config["search_budget"], core_depth=config.get("core_depth", 1),
        beam=config["selected_beam"], htr_weights=tuple(config["selected_htr_weights"]),
        confidence_weights=tuple(config["selected_confidence_weights"]),
        max_cwe_depth=config["max_cwe_depth"],
    )


                                 
    required_refs = {}
    for patch in val + test_queries:
        for ref, _score in retriever.rank(patch, run_args.pvr_weights, run_args.top_k):
            required_refs[ref.key] = ref
        for ref, _score in retriever.rank_semantic_only(patch, run_args.top_k):
            required_refs[ref.key] = ref
    required_targets = {patch.key: patch for patch in val + test_queries}
    cache_started = time.perf_counter()
    for index, patch in enumerate(list(required_refs.values()) + list(required_targets.values()), 1):
        extractor.extract(patch)
        if index % 250 == 0:
            print(f"[ablation-cache {index}/{len(required_refs)+len(required_targets)}]", flush=True)
    cache_precompute = {"unique_reference_patches": len(required_refs),
                        "target_patches": len(required_targets),
                        "elapsed_seconds": time.perf_counter() - cache_started,
                        "cache_only": not args_cli.allow_api,
                        "api_calls": extractor.calls,
                        "cache_hits": extractor.cached,
                        "live_input_tokens": extractor.input_tokens,
                        "live_output_tokens": extractor.output_tokens,
                        "unique_cache_generation_input_tokens": extractor.cache_input_tokens,
                        "unique_cache_generation_output_tokens": extractor.cache_output_tokens}

    variants = {
        "without_pvr": {
            "label": "W/O PVR",
            "removed": ["patch-aware retrieval"],
            "replacement": "semantic similarity only",
            "retained": ["PGC", "TCPEA", "NERP", "HTR", "confidence estimation"],
            "score_field": "nerp_score", "use_coverage": True, "use_alignment": True,
            "initial_htr_weights": tuple(config["selected_htr_weights"]),
            "weight_candidates": list(dict.fromkeys([tuple(config["selected_htr_weights"]), *map(tuple, config["configuration"]["htr_validation_grid"]["weights"])])),
        },
        "without_sea": {
            "label": "W/O SEA",
            "removed": ["TCPEA", "NERP"],
            "replacement": "PVR-score-weighted historical-path support",
            "retained": ["PVR", "PGC", "HTR", "confidence estimation"],
            "score_field": "pvr_score", "use_coverage": False, "use_alignment": False,
            "initial_htr_weights": (1.0, 0.0, 0.0),
            "weight_candidates": [(1.0, 0.0, 0.0)],
        },
        "without_htr": {
            "label": "W/O HTR",
            "removed": ["taxonomy-constrained hierarchical decoding"],
            "replacement": "flat NERP-weighted voting over historical CWE paths",
            "retained": ["PVR", "PGC", "TCPEA", "NERP"],
            "score_field": "nerp_score", "use_coverage": True, "use_alignment": True,
            "initial_htr_weights": None,
            "weight_candidates": list(dict.fromkeys([tuple(config["selected_htr_weights"]), *map(tuple, config["configuration"]["htr_validation_grid"]["weights"])])),
        },
    }
    summary = {"base_run_dir": str(args_cli.base_run_dir.resolve()),
               "dataset": config["dataset"],
               "dataset_split_policy": config["dataset_split_policy"],
               "split_integrity_audit": split_audit,
               "reference_filter_audit": reference_filter_audit,
               "base_run_config_sha256": engine._sha(config),
               "backend": config["backend"], "model": config["model"],
               "source_sha256": config["source_sha256"],
               "ablation_runner_sha256": engine._sha(Path(__file__).read_bytes()),
               "input_sha256": config["input_sha256"],
               "taxonomy_csv_sha256": config["taxonomy_csv_sha256"],
               "encoder_snapshot_sha256": config["encoder_snapshot_sha256"],
               "split_keys_sha256": {name: engine._sha(config["split_keys"][name])
                                     for name in ("train", "validation", "test")},
               "component_ablation_protocol": "Section 4.5 leave-one-component-out; PGC fixed",
               "cache_precompute": cache_precompute, "variants": {}}

    for variant, spec in variants.items():
        variant_dir = args_cli.out / variant
        variant_dir.mkdir(parents=True, exist_ok=False)
        validation_raw = _serialize_rows(val, train, retriever, extractor, encoder,
                                         taxonomy, reference_paths, run_args,
                                         variant, variant_dir, "validation")
        if variant != "without_htr":
            selected_htr, htr_grid = engine.tune_htr(
                val, validation_raw, taxonomy, reference_paths,
                initial_weights=spec["initial_htr_weights"],
                initial_beam=run_args.beam, max_depth=run_args.max_cwe_depth,
                score_field=spec["score_field"],
                use_coverage=spec["use_coverage"],
                use_alignment=spec["use_alignment"],
                weight_candidates=spec["weight_candidates"],
                beam_candidates=config["configuration"]["htr_validation_grid"]["beam_widths"])
            run_args.htr_weights = tuple(selected_htr["weights"])
            run_args.beam = int(selected_htr["beam"])
            confidence_weights, confidence_grid = engine.tune_confidence_weights(
                val, validation_raw, taxonomy, reference_paths,
                run_args.htr_weights, run_args.beam, run_args.max_cwe_depth,
                use_coverage=spec["use_coverage"],
                use_alignment=spec["use_alignment"],
                score_field=spec["score_field"])
            run_args.confidence_weights = confidence_weights
        else:
            selected_htr, htr_grid = None, []
            confidence_weights, confidence_grid = None, []

        validation_final = _finalize(validation_raw, variant, taxonomy, reference_paths, run_args)
        validation_labels = {patch.key: patch.label for patch in val}
        for row in validation_final:
            row["ground_truth"] = list(validation_labels[row["key"]])
        validation_metrics = core.evaluate(val, [
            {"key": row["key"], "path": row["prediction"], "status": row["status"]}
            for row in validation_final])
        (variant_dir / "validation_predictions.json").write_text(
            json.dumps(validation_final, indent=2), encoding="utf-8")
        (variant_dir / "validation_metrics.json").write_text(
            json.dumps(validation_metrics, indent=2), encoding="utf-8")

        test_raw = _serialize_rows(test_queries, train, retriever, extractor, encoder,
                                   taxonomy, reference_paths, run_args,
                                   variant, variant_dir, "test")
        test_final = _finalize(test_raw, variant, taxonomy, reference_paths, run_args)
        test_labels = {patch.key: patch.label for patch in test}
        for row in test_final:
            row["ground_truth"] = list(test_labels[row["key"]])
        taxonomy_audit.update(engine.validate_frozen_taxonomy_paths({"test": test}, taxonomy))
        test_metrics = core.evaluate(test, [
            {"key": row["key"], "path": row["prediction"], "status": row["status"]}
            for row in test_final])
        (variant_dir / "test_predictions.json").write_text(
            json.dumps(test_final, indent=2), encoding="utf-8")
        (variant_dir / "test_metrics.json").write_text(
            json.dumps(test_metrics, indent=2), encoding="utf-8")

        variant_config = {
            "variant": variant, "label": spec["label"],
            "dataset": config["dataset"],
            "dataset_split_policy": config["dataset_split_policy"],
            "reference_filter_audit": reference_filter_audit,
            "removed": spec["removed"], "replacement": spec["replacement"],
            "retained_components": spec["retained"],
            "pgc_unchanged": True,
            "top_k": run_args.top_k,
            "retrieval_method": "semantic_similarity_only" if variant == "without_pvr" else "full_patch_aware_retrieval",
            "retrieval_weights_used": None if variant == "without_pvr" else list(run_args.pvr_weights),
            "selected_htr_weights": list(run_args.htr_weights) if variant != "without_htr" else None,
            "selected_beam": run_args.beam if variant != "without_htr" else None,
            "selected_confidence_weights": list(run_args.confidence_weights) if variant != "without_htr" else None,
            "score_field": spec["score_field"],
            "coverage_enabled": spec["use_coverage"],
            "alignment_enabled": spec["use_alignment"],
            "split_keys_sha256": summary["split_keys_sha256"],
            "taxonomy_csv_sha256": config["taxonomy_csv_sha256"],
            "encoder_snapshot_sha256": config["encoder_snapshot_sha256"],
            "htr_validation_grid": htr_grid,
            "confidence_validation_grid": confidence_grid,
        }
        (variant_dir / "variant_config.json").write_text(
            json.dumps(variant_config, indent=2), encoding="utf-8")
        variant_manifest = {
            "variant_config_sha256": engine._sha(variant_config),
            "source_sha256": config["source_sha256"],
            "ablation_runner_sha256": summary["ablation_runner_sha256"],
            "split_keys_sha256": summary["split_keys_sha256"],
            "taxonomy_csv_sha256": config["taxonomy_csv_sha256"],
            "encoder_snapshot_sha256": config["encoder_snapshot_sha256"],
            "artifacts": {path.name: engine._sha(path.read_bytes())
                          for path in sorted(variant_dir.iterdir()) if path.is_file()},
        }
        (variant_dir / "manifest.json").write_text(
            json.dumps(variant_manifest, indent=2), encoding="utf-8")
        summary["variants"][variant] = {
            "label": spec["label"],
            "test_metrics": test_metrics,
            "validation_metrics": validation_metrics,
            "variant_dir": str(variant_dir.resolve()),
        }
                                                                              
                                                                                
        run_args.htr_weights = tuple(config["selected_htr_weights"])
        run_args.beam = int(config["selected_beam"])
        run_args.confidence_weights = tuple(config["selected_confidence_weights"])

    full_test_metrics = json.loads((args_cli.base_run_dir / "test_metrics.json").read_text(encoding="utf-8"))
    summary["full_pipeline_test_metrics"] = full_test_metrics
    depth_key = f"depth_{config['max_cwe_depth']}"
    full_depth_metrics = full_test_metrics.get(depth_key, {})
    for variant, variant_summary in summary["variants"].items():
        variant_depth_metrics = variant_summary["test_metrics"].get(depth_key, {})
        delta = {}
        for metric_name in ("weighted_f1", "macro_f1", "mcc"):
            full_value = float(full_depth_metrics.get(metric_name, 0.0))
            variant_value = float(variant_depth_metrics.get(metric_name, 0.0))
            delta[metric_name] = {
                "absolute_change_variant_minus_full": variant_value - full_value,
                "relative_reduction_percent": (100.0 * (full_value - variant_value) / full_value)
                    if full_value else None,
            }
        variant_summary["delta_vs_full_pipeline"] = delta
    summary["taxonomy_path_audit"] = taxonomy_audit
    summary["api_usage"] = {
        "calls": extractor.calls, "cache_hits": extractor.cached,
        "live_input_tokens": extractor.input_tokens,
        "live_output_tokens": extractor.output_tokens,
        "unique_cache_generation_input_tokens": extractor.cache_input_tokens,
        "unique_cache_generation_output_tokens": extractor.cache_output_tokens,
        "cache_entries": [{"path": str(path), "sha256": engine._sha(path.read_bytes())}
                          for path in sorted(set(extractor.cache_entries))],
    }
    summary_path = args_cli.out / "ablation_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    ablation_manifest = {
        "dataset": config["dataset"],
        "dataset_split_policy": config["dataset_split_policy"],
        "split_integrity_audit": split_audit,
        "reference_filter_audit": reference_filter_audit,
        "base_run_config_sha256": summary["base_run_config_sha256"],
        "source_sha256": summary["source_sha256"],
        "ablation_runner_sha256": summary["ablation_runner_sha256"],
        "input_sha256": summary["input_sha256"],
        "taxonomy_csv_sha256": summary["taxonomy_csv_sha256"],
        "encoder_snapshot_sha256": summary["encoder_snapshot_sha256"],
        "split_keys_sha256": summary["split_keys_sha256"],
        "summary_sha256": engine._sha(summary_path.read_bytes()),
        "variant_manifests": {
            variant: engine._sha((args_cli.out / variant / "manifest.json").read_bytes())
            for variant in variants
        },
        "artifacts": {
            path.relative_to(args_cli.out).as_posix(): engine._sha(path.read_bytes())
            for path in sorted(args_cli.out.rglob("*"))
            if path.is_file() and path.name != "ablation_manifest.json"
        },
    }
    (args_cli.out / "ablation_manifest.json").write_text(
        json.dumps(ablation_manifest, indent=2), encoding="utf-8")
    print(f"Component ablations complete: {args_cli.out}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"CWEMap component ablation failed: {exc}", file=sys.stderr)
        raise

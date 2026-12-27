"""Validate CWEMap experiment inputs and emit a reproducibility manifest."""
from __future__ import annotations
import argparse, sys, importlib.util, os
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from reproducibility import write_preflight_manifest
from split_integrity import prepare_partition_rows
import cwemap_approach as core

def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', choices=['treevul', 'primevul'], required=True)
    p.add_argument('--data-dir', type=Path, required=True)
    p.add_argument('--taxonomy-csv', type=Path, required=True)
    p.add_argument('--encoder', required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--evidence-source', type=Path)
    p.add_argument('--annotation-cache', type=Path)
    p.add_argument('--require-local-encoder', action='store_true')
    p.add_argument('--backend', choices=['deepseek', 'openai', 'gemini'], default='deepseek')
    p.add_argument('--allow-api', action='store_true')
    args = p.parse_args()
    errors=[]
    for module in ("numpy", "networkx", "sklearn", "torch", "transformers", "yaml"):
        if importlib.util.find_spec(module) is None:
            errors.append(f"Required package not installed: {module}")
    if args.allow_api:
        module = "google.genai" if args.backend == "gemini" else "openai"
        try:
            installed = importlib.util.find_spec(module) is not None
        except ModuleNotFoundError:
            installed = False
        if not installed:
            errors.append(f"Required provider SDK not installed: {module}")
        keys = {"deepseek": ("DEEPSEEK_API_KEY",), "openai": ("OPENAI_API_KEY",),
                "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY")}[args.backend]
        if not any(os.getenv(key) for key in keys):
            errors.append("Set the selected provider API key")
    for name in ('train_set.json','validation_set.json','test_set.json'):
        if not (args.data_dir/name).is_file(): errors.append(f'Missing dataset split: {args.data_dir/name}')
    taxonomy=args.taxonomy_csv
    if not taxonomy.is_file(): errors.append(f'Missing taxonomy file: {taxonomy}')
    enc=Path(args.encoder).expanduser()
    if args.require_local_encoder and not enc.exists(): errors.append(f'Encoder is not a local path: {args.encoder}')
    if args.evidence_source and not args.evidence_source.is_dir(): errors.append(f'Saved evidence directory does not exist: {args.evidence_source}')
    if args.annotation_cache and not args.annotation_cache.exists(): errors.append(f'Annotation cache path does not exist: {args.annotation_cache}')
    split_audit = None
    if not errors:
        try:
            train_rows = core.read_rows(args.data_dir / 'train_set.json')
            validation_rows = core.read_rows(args.data_dir / 'validation_set.json')
            test_rows = core.read_rows(args.data_dir / 'test_set.json')
            eligible, split_audit, reference_filter_audit = prepare_partition_rows({
                'train': train_rows,
                'validation': validation_rows,
                'test': test_rows,
            }, args.dataset)
            taxonomy_graph = core.Taxonomy([], taxonomy_csv=taxonomy)
            for name, rows in eligible.items():
                if not core.pick_patches(rows, name, None, args.seed, set(), required_depth=3, taxonomy=taxonomy_graph):
                    raise ValueError(f"No eligible depth-three commits in {name}")

        except Exception as exc:
            errors.append(f'Split-integrity/reference-filter audit failed: {exc}')
    if errors:
        print('PREFLIGHT FAILED',file=sys.stderr)
        for e in errors: print(' - '+e,file=sys.stderr)
        return 2
    manifest=write_preflight_manifest(args.out,ROOT,args.seed,args.data_dir,taxonomy,args.encoder,
                                      args.evidence_source,args.annotation_cache,
                                      dataset=args.dataset, split_audit=split_audit,
                                      reference_filter_audit=reference_filter_audit)
    print(f'PREFLIGHT PASSED. Manifest: {manifest}')
    return 0
if __name__=='__main__': raise SystemExit(main())

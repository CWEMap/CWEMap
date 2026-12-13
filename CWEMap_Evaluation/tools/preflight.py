#!/usr/bin/env python3
"""Validate CWEMap experiment inputs and emit a reproducibility manifest."""
from __future__ import annotations
import argparse, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from reproducibility import write_preflight_manifest
from split_integrity import audit_split_integrity, filter_training_references_by_sha
import cwemap_approach as core

def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', choices=['treevul', 'primevul'], required=True)
    p.add_argument('--data-dir', type=Path, required=True)
    tax = p.add_mutually_exclusive_group(required=True)
    tax.add_argument('--taxonomy-csv', type=Path)
    tax.add_argument('--taxonomy-json', type=Path)
    p.add_argument('--encoder', required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--evidence-source', type=Path)
    p.add_argument('--annotation-cache', type=Path)
    p.add_argument('--require-local-encoder', action='store_true')
    args = p.parse_args()
    errors=[]
    for name in ('train_set.json','validation_set.json','test_set.json'):
        if not (args.data_dir/name).is_file(): errors.append(f'Missing dataset split: {args.data_dir/name}')
    taxonomy=args.taxonomy_csv or args.taxonomy_json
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
            split_audit = audit_split_integrity({
                'train': train_rows,
                'validation': validation_rows,
                'test': test_rows,
            }, args.dataset)
            _filtered_train, reference_filter_audit = filter_training_references_by_sha(
                train_rows, validation_rows, test_rows)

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

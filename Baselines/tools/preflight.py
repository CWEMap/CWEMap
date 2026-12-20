from __future__ import annotations
import argparse
import importlib.util
import os
import sys
from pathlib import Path

MODULES = {
    "treevul": ["numpy", "sklearn", "torch", "transformers"],
    "vpfinder": ["numpy", "sklearn", "torch", "transformers"],
    "vanilla": ["sklearn", "openai"],
    "vulread_prepare": ["sklearn", "openai", "sentence_transformers"],
    "vulread_train": ["sklearn", "torch", "transformers", "peft", "bitsandbytes", "accelerate"],
    "bootstrap": ["numpy", "sklearn"],
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", choices=["treevul", "vpfinder", "vanilla", "vulread", "all", "bootstrap"], required=True)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--taxonomy-csv", type=Path)
    parser.add_argument("--run-config", type=Path)
    parser.add_argument("--benchmark-manifest", type=Path)
    parser.add_argument("--dataset", choices=["treevul", "primevul"])
    parser.add_argument("--abstraction-classes-json", type=Path)
    parser.add_argument("--require-api-key", action="store_true")
    parser.add_argument("--api-key-env", default="DEEPSEEK_API_KEY")
    parser.add_argument("--require-cuda", action="store_true")
    args = parser.parse_args()
    required = []
    if args.baseline == "all":
        required = sorted({module for group in MODULES.values() for module in group})
    elif args.baseline == "vulread":
        required = sorted(set(MODULES["vulread_prepare"] + MODULES["vulread_train"]))
    else:
        required = MODULES[args.baseline]
    missing = [name for name in required if importlib.util.find_spec(name) is None]
    errors = []
    if missing:
        errors.append("Missing Python modules: " + ", ".join(missing))
    if args.data_dir:
        for name in ("train_set.json", "validation_set.json", "test_set.json"):
            if not (args.data_dir / name).is_file():
                errors.append(f"Missing dataset file: {args.data_dir / name}")
    if args.taxonomy_csv and not args.taxonomy_csv.is_file():
        errors.append(f"Missing taxonomy CSV: {args.taxonomy_csv}")
    if args.benchmark_manifest and not args.benchmark_manifest.is_file():
        errors.append(f"Missing benchmark manifest: {args.benchmark_manifest}")
    if args.run_config and not args.run_config.is_file():
        errors.append(f"Missing run configuration: {args.run_config}")
    if args.baseline in {"vulread", "all"}:
        if args.abstraction_classes_json and not args.abstraction_classes_json.is_file():
            errors.append(f"Missing abstraction schema: {args.abstraction_classes_json}")
        if not args.abstraction_classes_json:
            errors.append("VulReaD requires --abstraction-classes-json with the original 13-class schema")
    if args.require_api_key and not os.environ.get(args.api_key_env):
        errors.append(f"{args.api_key_env} is not set")
    if args.require_cuda:
        try:
            import torch
            if not torch.cuda.is_available():
                errors.append("CUDA is not available to PyTorch")
        except ImportError:
            errors.append("PyTorch is required for CUDA validation")
    if not errors and args.dataset and args.data_dir and args.taxonomy_csv:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        try:
            from benchmark_protocol import _load_protocol
            _load_protocol(args.data_dir, args.dataset, args.taxonomy_csv, args.run_config, args.benchmark_manifest)
            if args.abstraction_classes_json:
                from vulread import _load_abstraction_schema
                _load_abstraction_schema(args.abstraction_classes_json)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(str(exc))
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
    print("Preflight passed for", args.baseline)


if __name__ == "__main__":
    main()

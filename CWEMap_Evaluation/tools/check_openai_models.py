#!/usr/bin/env python3
"""Check OpenAI model availability for this API key and print the selected model."""
from __future__ import annotations
import argparse
import os
import sys

DEFAULT_PRIORITY = ("o4-mini", "gpt-5-mini")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--priority", default=os.environ.get("OPENAI_MODEL_PRIORITY", ",".join(DEFAULT_PRIORITY)),
                        help="Comma-separated model priority; defaults to o4-mini,gpt-5-mini")
    parser.add_argument("--write-env", default=None,
                        help="Optional path to write OPENAI_RESOLVED_MODEL=<model>")
    args = parser.parse_args()
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        print("ERROR: OPENAI_API_KEY is not set", file=sys.stderr)
        return 2
    try:
        from openai import OpenAI
    except ImportError:
        print("ERROR: install the SDK with pip install 'openai>=2.0.0'", file=sys.stderr)
        return 2
    try:
        client = OpenAI(api_key=key, timeout=60.0, max_retries=1)
        models = list(client.models.list())
    except Exception as exc:
        print(f"ERROR: model availability check failed: {exc}", file=sys.stderr)
        return 2
    active = {}
    for item in models:
        model_id = getattr(item, "id", None)
        shutdown_date = getattr(item, "shutdown_date", None)
        if model_id:
            active[str(model_id)] = shutdown_date
    active_ids = {model_id for model_id, shutdown in active.items() if not shutdown}
    priority = [x.strip() for x in args.priority.split(",") if x.strip()]
    print("OpenAI model availability for this API key")
    for model in priority:
        state = "AVAILABLE" if model in active_ids else ("SHUTDOWN" if model in active else "NOT LISTED / NO ACCESS")
        print(f"  {model}: {state}")
    selected = next((model for model in priority if model in active_ids), None)
    if not selected:
        print("ERROR: none of the configured preferred models is available.", file=sys.stderr)
        print("Set OPENAI_MODEL_PRIORITY to an approved model ID after reviewing account access.", file=sys.stderr)
        return 2
    print(f"SELECTED_MODEL={selected}")
    if args.write_env:
        with open(args.write_env, "w", encoding="utf-8") as handle:
            handle.write(f"export OPENAI_RESOLVED_MODEL='{selected}'\n")
        print(f"Environment snippet written to: {args.write_env}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

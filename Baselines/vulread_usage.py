from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
from statistics import median

DEFAULT_MAX_INPUT_TOKENS = 14336
DEFAULT_MAX_NEW_TOKENS = 2048


def adapter_fingerprint(adapter_dir):
    root = Path(adapter_dir)
    if not (root / "adapter_config.json").is_file():
        raise ValueError("The API deployment requires a trained PEFT adapter configuration")
    weights = sorted(p for p in root.rglob("adapter_model*") if p.is_file())
    if not weights:
        raise ValueError("The API deployment requires trained PEFT adapter weights")
    digest = hashlib.sha256()
    for path in [root / "adapter_config.json", *weights]:
        digest.update(str(path.relative_to(root)).encode("utf-8") + b"\0")
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        digest.update(b"\0")
    return digest.hexdigest()


def _valid_context(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 10**9


def effective_context(model, tokenizer, declared=None):
    limits = []
    for value in (getattr(getattr(model, "config", None), "max_position_embeddings", None),
                  getattr(getattr(model, "config", None), "n_positions", None),
                  getattr(tokenizer, "model_max_length", None), declared):
        if _valid_context(value):
            limits.append(value)
    if not limits:
        raise ValueError("No model context window is available; supply --model-context-limit")
    return min(limits)


def effective_input_limit(max_input, max_new, context):
    if min(max_input, max_new, context) < 1 or max_new >= context:
        raise ValueError("Generation budget leaves no input tokens in the model context")
    return min(max_input, context - max_new)


def bounded_prompt_ids(tokenizer, formatted, limit):
    ids = tokenizer(formatted, add_special_tokens=False, truncation=False)["input_ids"]
    if not ids:
        raise ValueError("Empty inference prompt")
    original_count = len(ids)
    if original_count > limit:
        head = limit // 4
        ids = ids[:head] + ids[-(limit-head):] if head else ids[-limit:]
    return list(ids), original_count


def _is_token_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _price(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite, nonnegative USD price per million tokens")
    return float(value)


def load_deployment_manifest(path, out, student_model, teacher_model=None):
    if not path:
        raise ValueError("API inference requires --api-deployment-manifest for the deployed trained student")
    manifest = json.loads(Path(path).read_text(encoding="utf-8"))
    required = {"student_base_model", "adapter_sha256", "served_model_id", "base_url", "context_window",
                "input_price_per_million", "output_price_per_million", "price_source"}
    if not isinstance(manifest, dict) or not required.issubset(manifest):
        raise ValueError("API deployment manifest is missing required identity, context or pricing fields")
    config = json.loads((Path(out) / "student_training_config.json").read_text(encoding="utf-8"))
    if config["student_base_model"] != student_model or manifest["student_base_model"] != student_model:
        raise ValueError("Deployment base model does not match the trained student")
    if manifest["adapter_sha256"] != adapter_fingerprint(Path(out) / "student_adapter"):
        raise ValueError("Deployment adapter fingerprint does not match the locally trained adapter")
    model_id = manifest["served_model_id"]
    if not isinstance(model_id, str) or not model_id.strip() or model_id in {student_model, teacher_model}:
        raise ValueError("Deploy the trained adapter under a distinct served model ID, not the unmodified base or teacher")
    if not isinstance(manifest["base_url"], str) or not manifest["base_url"].startswith(("https://", "http://")):
        raise ValueError("Deployment must provide an OpenAI-compatible API base URL")
    if not _valid_context(manifest["context_window"]):
        raise ValueError("Deployment context_window must be a positive integer")
    if not isinstance(manifest["price_source"], str) or not manifest["price_source"].strip():
        raise ValueError("Record the provider's actual pricing source and date")
    manifest["input_price_per_million"] = _price(manifest["input_price_per_million"], "input price")
    manifest["output_price_per_million"] = _price(manifest["output_price_per_million"], "output price")
    if not (manifest["input_price_per_million"] or manifest["output_price_per_million"]):
        raise ValueError("The billed API protocol requires a nonzero provider rate")
    return manifest


def make_student_api_client(manifest, api_key_env):
    from openai import OpenAI
    key = os.getenv(api_key_env)
    if not key:
        raise RuntimeError(f"Missing API key environment variable {api_key_env}")
    return OpenAI(api_key=key, base_url=manifest["base_url"], max_retries=0)


def api_generate(client, manifest, ids, max_new, context):
    if len(ids) + max_new > context:
        raise ValueError("API request exceeds the deployment context window")
    response = client.completions.create(model=manifest["served_model_id"], prompt=ids,
        max_tokens=max_new, temperature=0.0)
    if getattr(response, "model", None) != manifest["served_model_id"]:
        raise RuntimeError("API response model differs from the declared trained adapter deployment")
    usage = getattr(response, "usage", None)
    p = getattr(usage, "prompt_tokens", None)
    c = getattr(usage, "completion_tokens", None)
    total = getattr(usage, "total_tokens", None)
    if not all(_is_token_count(x) for x in (p, c, total)):
        raise RuntimeError("Provider did not return complete token usage; API cost cannot be measured")
    if p != len(ids) or c > max_new or total != p + c:
        raise RuntimeError("Provider-reported usage does not match the submitted token IDs or configured generation budget")
    estimate = (p * manifest["input_price_per_million"] + c * manifest["output_price_per_million"]) / 1_000_000
    return response.choices[0].text or "", {
        "prompt_tokens": p, "completion_tokens": c, "total_tokens": total,
        "online_api_requests": 1, "estimated_online_api_cost_usd": estimate,
        "token_usage_source": "provider_response_usage",
        "served_model_id": response.model,
        "provider_response_id": getattr(response, "id", None),
    }


def summarize_inference(rows, backend, configuration):
    if not rows:
        raise ValueError("Cannot compute efficiency for an empty evaluation partition")
    n = len(rows)
    if backend not in {"local", "api"}:
        raise ValueError("Unknown inference backend")
    for row in rows:
        p, c, t = (row[k] for k in ("prompt_tokens", "completion_tokens", "total_tokens"))
        if not all(_is_token_count(x) for x in (p, c, t)) or t != p + c:
            raise ValueError("Invalid per-patch token accounting")
        if p > configuration["effective_max_input_tokens"] or c > configuration["max_new_tokens"]:
            raise ValueError("Per-patch tokens exceed recorded inference limits")
        if row["online_api_requests"] != int(backend == "api"):
            raise ValueError("Per-patch API request count disagrees with inference backend")
        cost = row["estimated_online_api_cost_usd"]
        if not isinstance(cost, (float, int)) or not math.isfinite(cost) or cost < 0 or (backend == "local" and cost != 0):
            raise ValueError("Invalid per-patch online API cost")
    prompt = sum(r["prompt_tokens"] for r in rows)
    completion = sum(r["completion_tokens"] for r in rows)
    costs = sum(r["estimated_online_api_cost_usd"] for r in rows)
    times = [float(r["inference_seconds"]) for r in rows]
    return {
        "inference_backend": backend, "evaluated_patches": n,
        "mean_end_to_end_seconds_per_patch": sum(times) / n,
        "median_end_to_end_seconds_per_patch": median(times),
        "mean_generation_seconds_per_patch": sum(float(r["generation_seconds"]) for r in rows) / n,
        "online_prompt_tokens": prompt, "online_completion_tokens": completion,
        "online_total_tokens": prompt + completion,
        "mean_online_tokens_per_patch": (prompt + completion) / n,
        "online_api_requests": sum(r["online_api_requests"] for r in rows),
        "estimated_online_api_cost_usd": costs,
        "mean_estimated_online_api_cost_usd_per_patch": costs / n if backend == "api" else None,
        "online_api_cost_applicable": backend == "api",
        "local_prompt_tokens": prompt if backend == "local" else None,
        "local_completion_tokens": completion if backend == "local" else None,
        "mean_local_tokens_per_patch": (prompt + completion) / n if backend == "local" else None,
        "local_api_cost_usd": 0.0 if backend == "local" else None,
        "truncated_patches": sum(r["prompt_truncated"] for r in rows),
        "token_usage_source": "provider_response_usage" if backend == "api" else "local_tokenizer_and_generated_token_ids",
        "inference_configuration": configuration,
        "timing_scope": "KG retrieval, prompt preparation, tokenization, generation or API request, and response parsing; excludes model loading, distillation and training",
        "cost_scope": "online inference only; provider token charges estimated from recorded rates, excluding offline distillation and training",
    }

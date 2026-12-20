import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import vulread
from vulread_usage import (adapter_fingerprint, effective_context, effective_input_limit,
    bounded_prompt_ids, load_deployment_manifest, api_generate, summarize_inference)


class Tokenizer:
    model_max_length = 16384

    def __call__(self, text, **kwargs):
        return {"input_ids": list(range(len(text)))}

    def apply_chat_template(self, messages, **kwargs):
        return "\n".join(m["content"] for m in messages)


class VulreadUsageTest(unittest.TestCase):
    def deployment(self, root):
        adapter = root / "student_adapter"
        adapter.mkdir()
        (adapter / "adapter_config.json").write_text("{}")
        (adapter / "adapter_model.safetensors").write_bytes(b"fixture adapter")
        (root / "student_training_config.json").write_text(json.dumps({
            "student_base_model": "fixture-student", "teacher_model": "fixture-teacher"}))
        data = {"student_base_model": "fixture-student", "adapter_sha256": adapter_fingerprint(adapter),
            "served_model_id": "fixture-adapter", "base_url": "https://example.invalid/v1",
            "context_window": 16384, "input_price_per_million": 0.2,
            "output_price_per_million": 0.7, "price_source": "test fixture rates"}
        path = root / "deployment.json"
        path.write_text(json.dumps(data))
        return data, path

    def test_default_budget_and_context(self):
        a = vulread.build_parser().parse_args(["infer", "--out", "out", "--prepared-dir", "prepared", "--split", "test"])
        self.assertEqual(a.max_input_tokens + a.max_new_tokens, 16384)
        self.assertGreater(a.max_input_tokens + a.max_new_tokens, 12450)
        self.assertEqual(a.inference_backend, "local")
        config = NS(config=NS(max_position_embeddings=8192))
        self.assertEqual(effective_context(config, Tokenizer()), 8192)
        self.assertEqual(effective_input_limit(a.max_input_tokens, a.max_new_tokens, 8192), 6144)
        with self.assertRaises(ValueError):
            effective_input_limit(100, 512, 512)

    def test_token_budget_preserves_head_and_tail(self):
        ids, raw = bounded_prompt_ids(Tokenizer(), "a"*200, 40)
        self.assertEqual(raw, 200)
        self.assertEqual(len(ids), 40)
        self.assertEqual(ids[:10], list(range(10)))
        self.assertEqual(ids[-30:], list(range(170, 200)))
        ids, raw = bounded_prompt_ids(Tokenizer(), "abc", 100)
        self.assertEqual(ids, [0, 1, 2])
        self.assertEqual(raw, 3)

    def test_deployment_identity_and_pricing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data, path = self.deployment(root)
            loaded = load_deployment_manifest(path, root, "fixture-student", "fixture-teacher")
            self.assertEqual(loaded, data)
            data["served_model_id"] = "fixture-teacher"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "distinct served model ID"):
                load_deployment_manifest(path, root, "fixture-student", "fixture-teacher")
            data["served_model_id"] = "fixture-adapter"
            data["adapter_sha256"] = "wrong"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "fingerprint"):
                load_deployment_manifest(path, root, "fixture-student", "fixture-teacher")
            data["adapter_sha256"] = adapter_fingerprint(root / "student_adapter")
            data["input_price_per_million"] = 0
            data["output_price_per_million"] = 0
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "nonzero"):
                load_deployment_manifest(path, root, "fixture-student", "fixture-teacher")

    def test_metered_completion_and_usage_validation(self):
        manifest = {"served_model_id": "trained-adapter", "input_price_per_million": 0.2,
                    "output_price_per_million": 0.7}
        def request(**kw):
            self.assertEqual(kw["model"], "trained-adapter")
            self.assertEqual(kw["prompt"], [1]*12000)
            self.assertEqual(kw["max_tokens"], 2048)
            return NS(model="trained-adapter", id="response-1", choices=[NS(text="{}")],
                      usage=NS(prompt_tokens=12000, completion_tokens=320, total_tokens=12320))
        client = NS(completions=NS(create=request))
        _, usage = api_generate(client, manifest, [1]*12000, 2048, 16384)
        self.assertAlmostEqual(usage["estimated_online_api_cost_usd"], (12000*0.2+320*0.7)/1_000_000)
        self.assertEqual(usage["total_tokens"], 12320)
        client.completions.create = lambda **kw: NS(model="trained-adapter", usage=None)
        with self.assertRaisesRegex(RuntimeError, "complete token usage"):
            api_generate(client, manifest, [1]*12000, 2048, 16384)
        client.completions.create = lambda **kw: NS(model="different", usage=None)
        with self.assertRaisesRegex(RuntimeError, "response model"):
            api_generate(client, manifest, [1]*12000, 2048, 16384)

    def test_local_summary_does_not_charge_teacher_cost(self):
        row = {"prompt_tokens": 30, "completion_tokens": 10, "total_tokens": 40,
               "online_api_requests": 0, "estimated_online_api_cost_usd": 0.0,
               "inference_seconds": 2.0, "generation_seconds": 1.0, "prompt_truncated": False}
        config = {"effective_max_input_tokens": 50, "max_new_tokens": 20}
        s = summarize_inference([row], "local", config)
        self.assertEqual(s["mean_online_tokens_per_patch"], 40)
        self.assertEqual(s["local_api_cost_usd"], 0.0)
        self.assertIsNone(s["mean_estimated_online_api_cost_usd_per_patch"])
        self.assertFalse(s["online_api_cost_applicable"])

    def test_api_inference_end_to_end_efficiency(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            data, manifest = self.deployment(base)
            prepared = base / "prepared"
            prepared.mkdir()
            example = {"example_id": "record-1", "commit_key": "record-1", "commit_sha": "a"*40,
                "true_cwe": "CWE-3", "true_path": ["CWE-1", "CWE-2", "CWE-3"], "input_patch": "validate input"}
            (prepared / "test.jsonl").write_text(json.dumps(example)+"\n")
            (prepared / "path_by_leaf.json").write_text(json.dumps({"CWE-3": example["true_path"]}))
            (prepared / "cwe_children.json").write_text(json.dumps({"__ROOT__": ["CWE-1"], "CWE-1": ["CWE-2"], "CWE-2": ["CWE-3"]}))
            (base / "vulread_kg_augmented.json").write_text(json.dumps({
                "cwes": {"CWE-3": {"name": "fixture", "text": "fixture description"}},
                "training_cwe_prior": {"CWE-3": 3}, "cwe_to_classes": {"CWE-3": []}, "classes": {}}))
            (base / "distillation_statistics.json").write_text(json.dumps({
                "teacher_usage": {"train": {"logical_total_tokens": 99999}},
                "teacher_estimated_cost_usd": {"train": 13.5}, "teacher_requested_model": "fixture-teacher"}))
            calls = []
            def request(**kw):
                calls.append(kw)
                p = len(kw["prompt"])
                return NS(model=data["served_model_id"], id="fixture-1",
                    choices=[NS(text=json.dumps({"cwe_id": "CWE-3"}))],
                    usage=NS(prompt_tokens=p, completion_tokens=11, total_tokens=p+11))
            client = NS(completions=NS(create=request))
            fake_transformers = NS(AutoTokenizer=NS(from_pretrained=lambda *args, **kwargs: Tokenizer()))
            a = vulread.build_parser().parse_args(["infer", "--out", str(base), "--prepared-dir", str(prepared),
                "--split", "test", "--student-model", "fixture-student", "--inference-backend", "api",
                "--api-deployment-manifest", str(manifest)])
            with patch.dict(sys.modules, {"transformers": fake_transformers}), patch.object(vulread, "make_student_api_client", return_value=client):
                a.func(a)
            result = json.loads((base / "test_efficiency.json").read_text())
            self.assertEqual(result["tokens_per_patch"], len(calls[0]["prompt"])+11)
            self.assertAlmostEqual(result["api_cost_usd_per_patch"], (len(calls[0]["prompt"])*0.2+11*0.7)/1_000_000)
            r = json.loads((base / "resource_usage.json").read_text())["test"]
            self.assertEqual(r["offline_teacher_distillation"]["teacher_estimated_cost_usd"]["train"], 13.5)
            self.assertEqual(r["online_api_requests"], 1)
            self.assertIsNone(r["local_api_cost_usd"])
            self.assertTrue(json.loads((base / "test_predictions.json").read_text())[0]["correct"])


if __name__ == "__main__":
    unittest.main()

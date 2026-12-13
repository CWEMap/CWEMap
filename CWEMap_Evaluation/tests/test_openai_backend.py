import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import cwemap_approach as cw


class FixtureModels:
    def __init__(self, records):
        self.records = records
    def list(self):
        return self.records


class FixtureClient:
    def __init__(self, records):
        self.models = FixtureModels(records)


class TestOpenAIBackend(unittest.TestCase):
    def test_schema_is_strict_and_has_required_annotation_fields(self):
        schema = cw.Extractor._openai_annotation_schema()
        self.assertEqual(schema["type"], "object")
        self.assertFalse(schema["additionalProperties"])
        item = schema["properties"]["annotations"]["items"]
        self.assertEqual(set(item["required"]), {
            "file_name", "phase", "entity", "role", "evidence", "rationale"
        })
        self.assertEqual(item["properties"]["phase"]["enum"], ["before", "delta", "after"])

    def test_model_selection_prefers_o4_mini_when_active(self):
        extractor = cw.Extractor.__new__(cw.Extractor)
        extractor.client = FixtureClient([
            SimpleNamespace(id="o4-mini", shutdown_date=None),
            SimpleNamespace(id="gpt-5-mini", shutdown_date=None),
        ])
        with patch.dict(os.environ, {"OPENAI_MODEL_PRIORITY": "o4-mini,gpt-5-mini"}):
            selected = extractor._resolve_openai_model("auto")
        self.assertEqual(selected, "o4-mini")

    def test_model_selection_falls_back_when_o4_mini_shutdown(self):
        extractor = cw.Extractor.__new__(cw.Extractor)
        extractor.client = FixtureClient([
            SimpleNamespace(id="o4-mini", shutdown_date="2026-10-23"),
            SimpleNamespace(id="gpt-5-mini", shutdown_date=None),
        ])
        with patch.dict(os.environ, {"OPENAI_MODEL_PRIORITY": "o4-mini,gpt-5-mini"}):
            selected = extractor._resolve_openai_model("auto")
        self.assertEqual(selected, "gpt-5-mini")

    def test_explicit_unavailable_model_fails_closed(self):
        extractor = cw.Extractor.__new__(cw.Extractor)
        extractor.client = FixtureClient([SimpleNamespace(id="gpt-5-mini", shutdown_date=None)])
        with self.assertRaisesRegex(RuntimeError, "not listed as active"):
            extractor._resolve_openai_model("o4-mini")


    def test_responses_api_parsing_and_token_accounting(self):
        class FixtureResponses:
            def create(self, **kwargs):
                self.kwargs = kwargs
                return SimpleNamespace(
                    status="completed",
                    output_text='{"annotations": []}',
                    usage=SimpleNamespace(input_tokens=123, output_tokens=45),
                )
        extractor = cw.Extractor.__new__(cw.Extractor)
        extractor.client = SimpleNamespace(responses=FixtureResponses())
        extractor.model = "gpt-5-mini"
        extractor.calls = 0
        extractor.input_tokens = extractor.output_tokens = extractor.total_tokens = 0
        patch = SimpleNamespace(key="repo::commit")
        result, usage = extractor._call_openai({"changed_files": []}, patch)
        self.assertEqual(result, {"annotations": []})
        self.assertEqual(usage["total_tokens"], 168)
        self.assertEqual(extractor.calls, 1)
        self.assertEqual(extractor.input_tokens, 123)
        self.assertEqual(extractor.output_tokens, 45)

    def test_openai_and_deepseek_cache_schema_are_separate(self):
        self.assertNotEqual(cw.OPENAI_CACHE_SCHEMA_VERSION, cw.SCHEMA_VERSION)

    def test_annotation_validation_rejects_invalid_phase(self):
        with self.assertRaises(ValueError):
            cw.validate_annotations({"annotations": [{
                "phase": "unknown", "role": "state", "entity": "x", "evidence": "x"
            }]})


if __name__ == "__main__":
    unittest.main()

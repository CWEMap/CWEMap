import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock
from cwemap_approach import Patch
from cwemap_pipeline import TripleExtractor

class TestOpenAIBackend(unittest.TestCase):
    def test_strict_schema_and_mocked_api_cache_roundtrip(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            extractor = TripleExtractor("openai","fixture",root)
            extractor.cache_only = False
            triples = {"before":[], "delta":[], "after":[], "cross_phase_edges":[]}
            create = Mock(return_value=SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(triples)),finish_reason="stop")],
                usage=SimpleNamespace(prompt_tokens=123,completion_tokens=45),model="fixture",id="response"))
            extractor.client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
            patch = Patch("k","repo","sha","A.c","x=input","validate(x)",("CWE-1",),"test")
            result = extractor.extract(patch)
            self.assertEqual(result["before"],[])
            self.assertEqual(extractor.input_tokens,123)
            args = create.call_args.kwargs
            self.assertEqual(args["model"], "fixture")
            self.assertTrue(args["response_format"]["json_schema"]["strict"])
            cached = TripleExtractor("openai","fixture",root)
            self.assertEqual(cached.extract(patch)["before"],[])
            self.assertEqual(cached.cached,1)
            self.assertEqual(cached.calls,0)
            other = TripleExtractor("deepseek","fixture",root)
            with self.assertRaisesRegex(RuntimeError,"cache miss"):
                other.extract(patch)

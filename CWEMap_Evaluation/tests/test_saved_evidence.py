import json
import unittest
from cwemap_pipeline import evidence_at_lambda, serialize_evidence_record

class TestSavedEvidence(unittest.TestCase):
    def test_evidence_alternatives_are_serializable_and_selectable(self):
        a = {"reference":"r", "pvr_score":.5, "nerp_score":.2,
             "mapping":{"nodes":{"q":"r"},"edges":{("q","q",0):("r","r",0)}}}
        b = dict(a,nerp_score=.8)
        item = dict(a,nerp_alternatives={"0.0":a,"1.0":b},reference_cwe_path=["CWE-1"])
        saved = json.loads(json.dumps(serialize_evidence_record(item)))
        picked = evidence_at_lambda([saved],1)
        self.assertEqual(picked[0]["nerp_score"],.8)
        self.assertEqual(picked[0]["reference_cwe_path"],["CWE-1"])
        self.assertEqual(len(picked[0]["mapping"]["edges"]),1)

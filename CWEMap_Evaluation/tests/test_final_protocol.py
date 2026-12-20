from __future__ import annotations

import unittest
from collections import defaultdict
from copy import deepcopy

from pgc_schema import validate_triples, triple_json_schema, _entity_id, _infer_node_type
from semantic_matching import bounded_semantic_vf2, nerp_score
from split_integrity import prepare_partition_rows


def triples():
    return {
        "before": [{"head": "File::method::buffer", "relation": "flows_to",
                    "tail": "File::method::read", "head_type": "untrusted_input",
                    "tail_type": "security_operation", "evidence_status": "observed"}],
        "delta": [{"head": "File::method::check", "relation": "guards",
                   "tail": "File::method::buffer", "head_type": "validation_check",
                   "tail_type": "untrusted_input", "evidence_status": "observed"}],
        "after": [],
        "cross_phase_edges": [{"source_phase": "delta", "source_entity": "File::method::check",
                               "relation": "controls", "target_phase": "before",
                               "target_entity": "File::method::read", "category": "dep",
                               "evidence_status": "inferred"}]
    }


class SchemaTests(unittest.TestCase):
    def test_strict_schema_properties_are_required(self):
        schema = triple_json_schema()
        self.assertEqual(set(schema["required"]), set(schema["properties"]))
        for item in schema["properties"].values():
            inner = item["items"]
            self.assertEqual(set(inner["properties"]), set(inner["required"]))
        validate_triples(triples(), strict=True)

    def test_type_is_independent_of_relation_and_preserves_case(self):
        self.assertEqual(_infer_node_type("buffer", "reads"), _infer_node_type("buffer", "validates"))
        self.assertNotEqual(_entity_id("File::method::x"), _entity_id("File::method::X"))
        data = triples()
        data["delta"][0]["tail_type"] = "validation_check"
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            validate_triples(data, strict=True)

    def test_unsupported_endpoint_and_reverse_correspondence_rejected(self):
        data = triples()
        data["cross_phase_edges"][0]["target_entity"] = "unrepresented"
        with self.assertRaisesRegex(ValueError, "endpoint"):
            validate_triples(data, strict=True)
        data = triples()
        data["cross_phase_edges"][0].update(source_entity="File::method::buffer",
                                             target_entity="File::method::buffer", category="corr")
        with self.assertRaisesRegex(ValueError, "phase order"):
            validate_triples(data, strict=True)


class PartitionTests(unittest.TestCase):
    def test_conflicts_removed_from_all_partitions_and_global_train_sha_filtered(self):
        def row(repo, sha):
            return {"repo": f"https://github.com/{repo}", "commit_id": sha * 40}
        raw = {"train": [row("a/project", "a"), row("a/project", "b"), row("a/project", "c")],
               "validation": [row("a/project", "a"), row("fork/project", "b"), row("q/project", "d")],
               "test": [row("x/project", "e")]}
        eligible, audit, ref = prepare_partition_rows(raw, "treevul")
        self.assertEqual([r["commit_id"] for r in eligible["train"]], ["c" * 40])
        self.assertEqual(len(eligible["validation"]), 2)
        self.assertEqual(ref["conflicting_partition_groups_excluded"], 1)
        self.assertTrue(audit["commit_identity_disjoint"])
        self.assertEqual(len(raw["train"]), 3)

    def test_validation_test_sha_conflict_is_excluded(self):
        row = lambda repo, sha: {"repo": repo, "commit_id": sha}
        raw = {"train": [row("train", "train")],
               "validation": [row("a", "same"), row("a", "validation")],
               "test": [row("b", "same"), row("b", "test")]}
        eligible, _, ref = prepare_partition_rows(raw, "treevul")
        self.assertEqual([r["commit_id"] for r in eligible["validation"]], ["validation"])
        self.assertEqual([r["commit_id"] for r in eligible["test"]], ["test"])
        self.assertEqual(ref["validation_test_shared_sha_groups_excluded"], 1)


class GraphFixture:
    def __init__(self, nodes, edges):
        class Nodes(dict):
            def __call__(self):
                return self.keys()
        self.nodes = Nodes({name: {"phase": "before", "node_type": typ, "normalized_entity": typ}
                            for name, typ in nodes})
        self._edges = [(u, v, k, {"relation": rel, "category": "intra",
                                 "src_phase": "before", "dst_phase": "before"})
                       for u, v, k, rel in edges]

    def __iter__(self):
        return iter(self.nodes)

    def edges(self, keys=True, data=True):
        return self._edges

    def out_edges(self, node, keys=True, data=True):
        return [edge for edge in self._edges if edge[0] == node]

    def in_edges(self, node, keys=True, data=True):
        return [edge for edge in self._edges if edge[1] == node]

    def degree(self, node):
        return len(self.out_edges(node)) + len(self.in_edges(node))

    def get_edge_data(self, u, v, default=None):
        return {k: attrs for x, y, k, attrs in self._edges if x == u and y == v} or default


class MatchingTests(unittest.TestCase):
    class Encoder:
        def similarity(self, a, b):
            return 1.0 if a == b else 0.1

    def test_parallel_assignments_all_enumerated_and_ranked(self):
        q = GraphFixture([("q1", "untrusted_input"), ("q2", "operation")], [("q1", "q2", 0, "reads")])
        r = GraphFixture([("r1", "untrusted_input"), ("r2", "operation")],
                         [("r1", "r2", 0, "writes"), ("r1", "r2", 1, "reads")])
        maps, diag = bounded_semantic_vf2(q, r, self.Encoder(), threshold=0, budget=100)
        self.assertEqual(len(maps), 2)
        best = max(maps, key=lambda mapping: nerp_score(q, r, mapping, self.Encoder())[0])
        self.assertEqual(best["edges"][("q1", "q2", 0)], ("r1", "r2", 1))
        self.assertFalse(diag["budget_exhausted"])
        maps, diag = bounded_semantic_vf2(q, r, self.Encoder(), threshold=0, budget=3)
        self.assertEqual(len(maps), 1)
        self.assertTrue(diag["budget_exhausted"])
        self.assertEqual(diag["attempted_assignments"], 3)

    def test_edge_instances_are_injective(self):
        q = GraphFixture([("q1", "untrusted_input"), ("q2", "operation")],
                         [("q1", "q2", 0, "reads"), ("q1", "q2", 1, "writes")])
        r = GraphFixture([("r1", "untrusted_input"), ("r2", "operation")],
                         [("r1", "r2", 0, "reads"), ("r1", "r2", 1, "writes")])
        maps, _ = bounded_semantic_vf2(q, r, self.Encoder(), threshold=0, budget=100)
        self.assertEqual(len(maps), 2)
        self.assertTrue(all(len(set(mapping["edges"].values())) == 2 for mapping in maps))


if __name__ == "__main__":
    unittest.main()

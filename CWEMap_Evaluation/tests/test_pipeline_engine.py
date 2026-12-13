import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import networkx as nx
import numpy as np

import cwemap_approach as core
from cwemap_pipeline import (
    validate_triples, materialize_triple_graph, bounded_semantic_vf2,
    nerp_score, htr_decode, security_core, run_patch, CWEMapRetriever,
    _patch_structural_signature, _patch_transition_document,
    tune_htr, tune_confidence_weights, TripleExtractor,
)
from split_integrity import audit_split_integrity, filter_training_references_by_sha


class CWEMapPipelineTests(unittest.TestCase):
    def setUp(self):
        self.encoder = core.FrozenEncoder("hash", "cpu")
        self.triples = {
            "before": [{"head": "src/User.java::upload(String)::filename",
                        "relation": "flows_to", "tail": "src/User.java::upload(String)::file_open",
                        "head_type": "untrusted_input", "tail_type": "operation",
                        "evidence_status": "observed"}],
            "delta": [{"head": "src/User.java::upload(String)::filename",
                       "relation": "checked_by", "tail": "src/User.java::upload(String)::path_guard",
                       "head_type": "untrusted_input", "tail_type": "validation_check",
                       "evidence_status": "observed"}],
            "after": [{"head": "src/User.java::upload(String)::path_guard",
                       "relation": "guards", "tail": "src/User.java::upload(String)::file_open",
                       "head_type": "validation_check", "tail_type": "operation",
                       "evidence_status": "inferred"}],
            "cross_phase_edges": [
                {"source_phase": "before", "source_entity": "src/User.java::upload(String)::filename",
                 "relation": "same_program_entity", "target_phase": "delta",
                 "target_entity": "src/User.java::upload(String)::filename",
                 "category": "corr", "evidence_status": "observed"}
            ]
        }

    def _taxonomy(self):
        class Taxonomy:
            children = {
                core.ROOT: ["CWE-664"],
                "CWE-664": ["CWE-706", "CWE-707"],
                "CWE-706": ["CWE-22"],
                "CWE-707": ["CWE-20"],
            }
        return Taxonomy()

    def test_schema_and_graph_materialization(self):
        validate_triples(self.triples)
        graph = materialize_triple_graph(self.triples)
        self.assertIsInstance(graph, nx.MultiDiGraph)
        self.assertGreaterEqual(graph.number_of_nodes(), 5)
        self.assertTrue(any(a.get("category") == "corr" for *_, a in graph.edges(data=True)))
        self.assertTrue(any(a.get("category") == "intra" for *_, a in graph.edges(data=True)))
        self.assertTrue(all("src_phase" in a and "dst_phase" in a for *_, a in graph.edges(data=True)))

    def test_exact_duplicate_edges_are_deduplicated_but_parallel_relations_survive(self):
        triples = {**self.triples, "before": [self.triples["before"][0],
            self.triples["before"][0], dict(self.triples["before"][0], relation="also_controls")]}
        graph = materialize_triple_graph(triples)
        intra = [a for *_, a in graph.edges(data=True)
                 if a.get("phase") == "before" and a.get("category") == "intra"]
        self.assertEqual(len(intra), 2)

    def test_invalid_provenance_rejected(self):
        bad = {**self.triples, "before": [dict(self.triples["before"][0], evidence_status="guess")]}
        with self.assertRaises(ValueError):
            validate_triples(bad)

    def test_cross_phase_edge_categories_enforce_entity_identity(self):
        bad_corr = {**self.triples, "cross_phase_edges": [dict(
            self.triples["cross_phase_edges"][0], target_entity="src/User.java::upload(String)::other") ]}
        with self.assertRaises(ValueError):
            validate_triples(bad_corr)
        bad_dep = {**self.triples, "cross_phase_edges": [dict(
            self.triples["cross_phase_edges"][0], category="dep") ]}
        with self.assertRaises(ValueError):
            validate_triples(bad_dep)

    def test_unqualified_names_do_not_create_automatic_correspondence_edges(self):
        triples = {
            "before": [{"head": "name", "relation": "flows_to", "tail": "open",
                        "head_type": "untrusted_input", "tail_type": "operation",
                        "evidence_status": "observed"}],
            "delta": [{"head": "name", "relation": "checked_by", "tail": "guard",
                       "head_type": "untrusted_input", "tail_type": "validation_check",
                       "evidence_status": "observed"}],
            "after": [], "cross_phase_edges": []}
        graph = materialize_triple_graph(triples)
        self.assertFalse(any(a.get("category") == "corr" for *_, a in graph.edges(data=True)))
        self.assertIn("name", graph.graph["unqualified_cross_phase_identity_candidates"])

    def test_cross_phase_endpoint_must_exist(self):
        bad = {**self.triples, "cross_phase_edges": [dict(
            self.triples["cross_phase_edges"][0], target_entity="missing_entity")]}
        with self.assertRaises(ValueError):
            materialize_triple_graph(bad)

    def test_tcpea_and_nerp(self):
        query_graph = materialize_triple_graph(self.triples)
        reference_graph = materialize_triple_graph(self.triples)
        query_core = security_core(query_graph, radius=1)
        mappings, diagnostic = bounded_semantic_vf2(
            query_core, reference_graph, self.encoder,
            threshold=-1.0, budget=10000)
        self.assertTrue(mappings)
        score, detail = nerp_score(query_core, reference_graph, mappings[0], self.encoder)
        self.assertGreaterEqual(score, 0.0)
        self.assertEqual(detail["matched_nodes"], len(mappings[0]["nodes"]))
        self.assertEqual(detail["matched_edges"], len(mappings[0]["edges"]))
        self.assertEqual(len(set(mappings[0]["edges"].values())), len(mappings[0]["edges"]))
        self.assertIn(diagnostic["status"], {"MATCHED", "BUDGET_EXHAUSTED"})

    def test_matcher_returns_all_mappings_found_within_budget_without_mapping_cap(self):
        q = nx.MultiDiGraph()
        q.add_node("q", phase="before", node_type="untrusted_input")
        r = nx.MultiDiGraph()
        for node in ("r1", "r2", "r3"):
            r.add_node(node, phase="before", node_type="untrusted_input")
        mappings, diagnostic = bounded_semantic_vf2(q, r, self.encoder, threshold=-1.0, budget=100)
        self.assertEqual(len(mappings), 3)
        self.assertEqual(diagnostic["mapping_count"], 3)
        self.assertFalse(diagnostic["budget_exhausted"])

    def test_security_core_expands_only_supported_dependency_edges(self):
        graph = nx.MultiDiGraph()
        graph.add_node("seed", phase="before", node_type="untrusted_input")
        graph.add_node("dep", phase="before", node_type="operation")
        graph.add_node("unrelated", phase="before", node_type="invocation_site")
        graph.add_edge("seed", "dep", category="intra", relation="reads",
                       src_phase="before", dst_phase="before")
        graph.add_edge("seed", "unrelated", category="intra", relation="calls",
                       src_phase="before", dst_phase="before")
        selected = security_core(graph, radius=1)
        self.assertIn("dep", selected)
        self.assertNotIn("unrelated", selected)

    def test_reference_matching_uses_full_reference_graph_not_reference_core(self):
        query = materialize_triple_graph(self.triples)
        reference = materialize_triple_graph(self.triples)
        reference.add_node("after::extra", entity="extra", normalized_entity="extra",
                           node_type="operation", phase="after")
        qcore = security_core(query, radius=1)
        maps, _ = bounded_semantic_vf2(qcore, reference, self.encoder,
                                       threshold=-1.0, budget=10000)
        self.assertTrue(maps)
        self.assertTrue(any("after::extra" not in m["nodes"].values() for m in maps))

    def test_htr_taxonomy_and_confidence(self):
        evidence = [
            {"reference": "r1", "nerp_score": 3.2, "phase_coverage": 1.0,
             "phases": ["before", "delta", "after"]},
            {"reference": "r2", "nerp_score": 2.8, "phase_coverage": .67,
             "phases": ["before", "delta"]},
        ]
        out = htr_decode(evidence,
            {"r1": ("CWE-664", "CWE-706", "CWE-22"),
             "r2": ("CWE-664", "CWE-706", "CWE-22")},
            self._taxonomy(), beam=3)
        self.assertEqual(out["path"], ["CWE-664", "CWE-706", "CWE-22"])
        self.assertEqual(out["confidence_type"], "uncalibrated_evidence_based_score")
        self.assertTrue(0 <= out["confidence"] <= 1)
        self.assertEqual(set(out["confidence_components"]), {
            "prediction_score_support", "candidate_separation", "phase_coverage",
            "historical_path_agreement"})

    def test_htr_candidate_scores_are_conditioned_on_historical_path_support(self):
        evidence = [
            {"reference": "r1", "nerp_score": 4.0, "phase_coverage": 1.0, "phases": ["before", "delta"]},
            {"reference": "r2", "nerp_score": 3.0, "phase_coverage": .5, "phases": ["before"]},
            {"reference": "r3", "nerp_score": 1.0, "phase_coverage": 1.0, "phases": ["before", "delta"]},
        ]
        out = htr_decode(evidence,
            {"r1": ("CWE-664", "CWE-706", "CWE-22"),
             "r2": ("CWE-664", "CWE-706", "CWE-22"),
             "r3": ("CWE-664", "CWE-707", "CWE-20")},
            self._taxonomy(), beam=5)
        by_path = {tuple(row["path"]): row for row in out["ranking"]}
        self.assertGreater(by_path[("CWE-664", "CWE-706", "CWE-22")]["alignment"],
                           by_path[("CWE-664", "CWE-707", "CWE-20")]["alignment"])
        self.assertAlmostEqual(out["confidence_components"]["phase_coverage"], 2.0 / 3.0)

    def test_tune_htr_has_no_hidden_global_args_dependency(self):
        patch = core.Patch("r::q", "r", "q", "A.java", "x=input", "check(x)",
                           ("CWE-664", "CWE-706", "CWE-22"), "validation")
        evidence = [{"reference": "r1", "nerp_score": 2.0, "phase_coverage": 1.0,
                     "phases": ["before", "delta", "after"]}]
        chosen, grid = tune_htr([patch], [{"key": patch.key, "evidence": evidence}],
                                self._taxonomy(), {"r1": ("CWE-664", "CWE-706", "CWE-22")},
                                initial_weights=(.6, .2, .2), initial_beam=2, max_depth=3)
        self.assertIn("weights", chosen)
        self.assertTrue(grid)

    def test_confidence_weights_are_validation_selected_on_simplex(self):
        patch = core.Patch("r::q", "r", "q", "A.java", "x=input", "check(x)",
                           ("CWE-664", "CWE-706", "CWE-22"), "validation")
        evidence = [{"reference": "r1", "nerp_score": 2.0, "phase_coverage": 1.0,
                     "phases": ["before", "delta", "after"]}]
        weights, grid = tune_confidence_weights(
            [patch], [{"key": patch.key, "evidence": evidence}], self._taxonomy(),
            {"r1": ("CWE-664", "CWE-706", "CWE-22")}, (.6, .2, .2), 3, 3)
        self.assertAlmostEqual(sum(weights), 1.0)
        self.assertEqual(len(grid), 286)

    def test_end_to_end_cwemap_pipeline_with_cached_triples(self):
        class FixtureExtractor:
            def extract(self, patch):
                return self.triples
            triples = self.triples

        target = core.Patch("r::target", "r", "target", "A.java", "String name=input;",
                            "validate(name); open(name);",
                            ("CWE-664", "CWE-706", "CWE-22"), "test")
        reference = core.Patch("r::ref", "r", "ref", "A.java", "String name=input;",
                               "validate(name); open(name);",
                               ("CWE-664", "CWE-706", "CWE-22"), "train")
        encoder = core.FrozenEncoder("hash", "cpu")
        retriever = core.Retriever([reference], [target], encoder)
        args = SimpleNamespace(seed=17, top_k=1, pvr_weights=(.5,.3,.2,.05,.05),
            relation_threshold=-1.0, search_budget=10000, core_depth=1, beam=2,
            htr_weights=(.6,.2,.2), confidence_weights=(.25,.25,.25,.25), max_cwe_depth=3)
        result = run_patch(target, [reference], retriever, FixtureExtractor(), encoder,
                           self._taxonomy(), {reference.key: reference.label}, args, "full")
        self.assertEqual(result["prediction"]["path"], list(reference.label))
        self.assertTrue(result["evidence"])
        self.assertTrue(result["tcpea_diagnostics"])

    def test_ablation_modes_follow_their_declared_replacements(self):
        class FixtureExtractor:
            def extract(self, patch):
                return self.triples
            triples = self.triples
        target = core.Patch("r::target", "r", "target", "A.java", "String name=input;",
                            "validate(name); open(name);", ("CWE-664", "CWE-706", "CWE-22"), "test")
        reference = core.Patch("r::ref", "r", "ref", "A.java", "String name=input;",
                               "validate(name); open(name);", ("CWE-664", "CWE-706", "CWE-22"), "train")
        encoder = core.FrozenEncoder("hash", "cpu")
        retriever = CWEMapRetriever([reference], [target], encoder)
        args = SimpleNamespace(seed=17, top_k=1, pvr_weights=(.5,.3,.2,.05,.05),
            relation_threshold=-1.0, search_budget=10000, core_depth=1, beam=2,
            htr_weights=(.6,.2,.2), confidence_weights=(.25,.25,.25,.25), max_cwe_depth=3)
        refs = {reference.key: reference.label}
        without_pvr = run_patch(target, [reference], retriever, FixtureExtractor(), encoder,
                                self._taxonomy(), refs, args, "without_pvr")
        self.assertEqual(without_pvr["retrieved"][0]["reference"], reference.key)
        without_sea = run_patch(target, [reference], retriever, FixtureExtractor(), encoder,
                                self._taxonomy(), refs, args, "without_sea")
        self.assertEqual(without_sea["tcpea_diagnostics"][0]["status"], "SEA_ABLATED_PGC_RETAINED")
        self.assertIn("pvr_score", without_sea["evidence"][0])
        self.assertNotIn("nerp_score", without_sea["evidence"][0])
        self.assertEqual(without_sea["target_core"].graph["core_mode"], "SEA_ablation_not_executed")
        without_htr = run_patch(target, [reference], retriever, FixtureExtractor(), encoder,
                                self._taxonomy(), refs, args, "without_htr")
        self.assertEqual(without_htr["prediction"]["status"], "FLAT_NERP_WEIGHTED_REFERENCE_VOTE")
        graph_shapes = {(x["target_graph"].number_of_nodes(), x["target_graph"].number_of_edges())
                        for x in (without_pvr, without_sea, without_htr)}
        self.assertEqual(len(graph_shapes), 1, "PGC graph construction must remain fixed across ablations")

    def test_run_patch_does_not_read_target_label(self):
        import inspect
        self.assertNotIn(".label", inspect.getsource(run_patch))

    def test_repository_overlap_is_reported_not_rejected(self):
        train = [{"repo": "https://github.com/Org/Project.git", "commit_id": "a"}]
        val = [{"repo": "git@github.com:org/project.git", "commit_id": "b"}]
        test = [{"repo": "https://github.com/org/project", "commit_id": "c"}]
        audit = audit_split_integrity(
            {"train": train, "validation": val, "test": test}, "treevul")
        self.assertFalse(audit["repository_disjoint_required"])
        self.assertEqual(audit["repository_counts"], {
            "train": 1, "validation": 1, "test": 1})
        self.assertEqual(audit["repository_overlap"]["train_validation"]["count"], 1)
        self.assertTrue(audit["commit_identity_disjoint"])

    def test_same_canonical_repository_commit_cannot_cross_partitions(self):
        train = [{"repo": "https://github.com/Org/Project.git", "commit_id": "abc"}]
        val = [{"repo": "git@github.com:org/project.git", "commit_id": "ABC"}]
        with self.assertRaisesRegex(ValueError, "same canonical"):
            audit_split_integrity(
                {"train": train, "validation": val, "test": []}, "treevul")

    def test_same_sha_in_different_repositories_is_reported_not_merged(self):
        sha = "a" * 40
        train = [{"repo": "https://github.com/org/project-a.git", "commit_id": sha}]
        val = [{"repo": "https://github.com/org/project-b.git", "commit_id": sha}]
        audit = audit_split_integrity(
            {"train": train, "validation": val, "test": []}, "primevul")
        self.assertTrue(audit["commit_identity_disjoint"])
        self.assertEqual(
            audit["same_sha_different_repository_cross_split"]["train_validation"]["count"], 1)

    def test_primevul_requires_full_40_character_commit_sha(self):
        train = [{"repo": "https://github.com/org/project", "commit_id": "abc123"}]
        with self.assertRaisesRegex(ValueError, "full 40-character"):
            audit_split_integrity(
                {"train": train, "validation": [], "test": []}, "primevul")

    def test_primevul_requires_canonical_repository_urls(self):
        train = [{"repo": "org/project", "commit_id": "a" * 40}]
        with self.assertRaisesRegex(ValueError, "repository URLs"):
            audit_split_integrity(
                {"train": train, "validation": [], "test": []}, "primevul")

    def test_primevul_chronology_is_verified_when_commit_dates_are_available(self):
        repo = "https://github.com/org/project"
        splits = {
            "train": [{"repo": repo, "commit_id": "a" * 40, "commit_date": "2020-01-01"}],
            "validation": [{"repo": repo, "commit_id": "b" * 40, "commit_date": "2021-01-01"}],
            "test": [{"repo": repo, "commit_id": "c" * 40, "commit_date": "2022-01-01"}],
        }
        audit = audit_split_integrity(splits, "primevul")
        self.assertEqual(audit["chronology_validation"]["status"], "verified")

    def test_primevul_chronology_rejects_out_of_order_partition_dates(self):
        repo = "https://github.com/org/project"
        splits = {
            "train": [{"repo": repo, "commit_id": "a" * 40, "commit_date": "2022-01-01"}],
            "validation": [{"repo": repo, "commit_id": "b" * 40, "commit_date": "2021-01-01"}],
            "test": [{"repo": repo, "commit_id": "c" * 40, "commit_date": "2023-01-01"}],
        }
        with self.assertRaisesRegex(ValueError, "not chronologically ordered"):
            audit_split_integrity(splits, "primevul")

    def test_pvr_semantic_only_is_not_random_sampling(self):
        ref1 = core.Patch("r::1", "r", "1", "A.java", "input user", "open user", ("CWE-22",), "train")
        ref2 = core.Patch("r::2", "r", "2", "B.java", "allocate buffer", "free buffer", ("CWE-119",), "train")
        query = core.Patch("r::q", "r", "q", "A.java", "input user", "open user", ("CWE-22",), "validation")
        retriever = CWEMapRetriever([ref1, ref2], [query], core.FrozenEncoder("hash", "cpu"))
        semantic = retriever.rank_semantic_only(query, 2)
        self.assertEqual(semantic[0][0].key, ref1.key)
        self.assertGreaterEqual(semantic[0][1], semantic[1][1])

    def test_transition_similarity_is_token_level_and_preserves_removed_added_sides(self):
        patch = core.Patch("r::x", "r", "x", "A.java", "oldName = input;", "newName = validate(input);",
                           ("CWE-22",), "train")
        doc = _patch_transition_document(patch)
        self.assertIn("REMOVED", doc)
        self.assertIn("ADDED", doc)
        self.assertIn("oldName", doc)
        self.assertIn("newName", doc)

    def test_pvr_structural_view_uses_local_method_context(self):
        patch = core.Patch("r::ctx", "r", "ctx", "Upload.java", "", "",
            ("CWE-22",), "train",
            method_context="Path resolve(String name) { if (!root.startsWith(name)) throw new IOException(); }")
        signature = _patch_structural_signature(patch)
        self.assertIn("context_api_resolve", signature)
        self.assertIn("context_control_if", signature)
        self.assertIn("context_security_path", signature)
        other = core.Patch("r::other", "r", "other", "Other.java", "int x=1;", "return x;",
                           ("CWE-664",), "train")
        query = core.Patch("r::query", "r", "query", "Q.java", "String p=input;", "resolve(p);",
                           ("CWE-22",), "validation")
        retriever = CWEMapRetriever([patch, other], [query], core.FrozenEncoder("hash", "cpu"))
        self.assertEqual(retriever.code_similarity.shape, (3, 2))

    def test_security_core_is_empty_without_security_seed(self):
        graph = nx.MultiDiGraph()
        graph.add_node("before::x", entity="x", normalized_entity="x",
                       node_type="operation", phase="before")
        core_graph = security_core(graph)
        self.assertEqual(core_graph.number_of_nodes(), 0)
        self.assertEqual(core_graph.graph["core_mode"], "empty_core_no_security_seed")

    def test_evidence_mapping_is_json_serializable(self):
        record = {"reference": "r", "nerp_score": 2.0,
                  "mapping": {"nodes": {"q1": "r1"},
                              "edges": {("q1", "q2", 0): ("r1", "r2", 3)}}}
        saved = engine_serialize(record)
        encoded = json.dumps(saved)
        self.assertIn("q1", encoded)
        self.assertIn("r2", encoded)

    def test_training_reference_scope_is_train_only_and_same_commit_is_audited(self):
        train = [{"repo": "https://github.com/org/project", "commit_id": "a" * 40}]
        val = [{"repo": "https://github.com/org/project", "commit_id": "b" * 40}]
        test = [{"repo": "https://github.com/org/project", "commit_id": "c" * 40}]
        audit = audit_split_integrity(
            {"train": train, "validation": val, "test": test}, "primevul")
        self.assertEqual(audit["reference_pool"], "training_partition_only")
        self.assertFalse(audit["validation_and_test_used_as_references"])
        self.assertTrue(audit["commit_identity_disjoint"])

    def test_training_reference_sha_filter_removes_cross_repository_matches(self):
        sha_shared = "a" * 40
        train = [
            {"repo": "https://github.com/org/train-a", "commit_id": sha_shared},
            {"repo": "https://github.com/org/train-b", "commit_id": "b" * 40},
        ]
        validation = [{"repo": "https://github.com/other/val", "commit_id": sha_shared}]
        test = [{"repo": "https://github.com/other/test", "commit_id": "c" * 40}]
        filtered, audit = filter_training_references_by_sha(train, validation, test)
        self.assertEqual([row["commit_id"] for row in filtered], ["b" * 40])
        self.assertEqual(audit["training_reference_records_removed"], 1)
        self.assertEqual(audit["training_commit_shas_removed"], 1)

    def test_validation_test_shared_sha_is_rejected_across_repositories(self):
        sha = "a" * 40
        train = [{"repo": "https://github.com/org/train", "commit_id": "b" * 40}]
        validation = [{"repo": "https://github.com/org/val", "commit_id": sha}]
        test = [{"repo": "https://github.com/fork/test", "commit_id": sha}]
        with self.assertRaisesRegex(ValueError, "validation and test"):
            filter_training_references_by_sha(train, validation, test)

    def test_legacy_cache_schema_is_read_after_pipeline_rename(self):
        from cwemap_pipeline import LEGACY_TRIPLE_SCHEMA_VERSION
        patch = core.Patch("r::legacy", "r", "legacy", "A.java", "x=input", "validate(x)",
                           ("CWE-22",), "train")
        with TemporaryDirectory() as tmp:
            extractor = TripleExtractor("openai", "test-model", Path(tmp), cache_only=True)
            payload = extractor._input(patch)
            signature = engine_sha([LEGACY_TRIPLE_SCHEMA_VERSION, "openai", "test-model", payload])
            legacy_path = extractor.cache / f"{signature}.json"
            legacy_path.write_text(json.dumps({**self.triples, "_provenance": {
                "schema": LEGACY_TRIPLE_SCHEMA_VERSION, "request_input_tokens": 7,
                "request_output_tokens": 3}}), encoding="utf-8")
            result = extractor.extract(patch)
            self.assertEqual(result["_provenance"]["legacy_cache_schema"], LEGACY_TRIPLE_SCHEMA_VERSION)
            self.assertEqual(extractor.usage_snapshot()["unique_cache_generation_input_tokens"], 7)

    def test_cache_token_provenance_is_counted_once_per_unique_cache_file(self):
        patch = core.Patch("r::c", "r", "c", "A.java", "x=input", "validate(x)",
                           ("CWE-22",), "train")
        with TemporaryDirectory() as tmp:
            extractor = TripleExtractor("openai", "test-model", Path(tmp), cache_only=True)
            payload = extractor._input(patch)
            signature = engine_sha([engine_schema(), "openai", "test-model", payload])
            cache_path = extractor.cache / f"{signature}.json"
            cache_path.write_text(json.dumps({**self.triples, "_provenance": {
                "request_input_tokens": 100, "request_output_tokens": 20}}), encoding="utf-8")
            extractor.extract(patch)
            first = extractor.usage_snapshot()
            extractor.extract(patch)
            second = extractor.usage_snapshot()
            self.assertEqual(first["unique_cache_generation_input_tokens"], 100)
            self.assertEqual(second["unique_cache_generation_input_tokens"], 100)
            self.assertEqual(second["cache_hits"], 2)


def engine_serialize(record):
    from cwemap_pipeline import serialize_evidence_record
    return serialize_evidence_record(record)


def engine_sha(value):
    from cwemap_pipeline import _sha
    return _sha(value)


def engine_schema():
    from cwemap_pipeline import TRIPLE_SCHEMA_VERSION
    return TRIPLE_SCHEMA_VERSION


if __name__ == "__main__":
    unittest.main()

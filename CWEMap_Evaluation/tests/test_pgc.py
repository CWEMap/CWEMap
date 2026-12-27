import unittest
from cwemap_approach import Patch, ProgramGraphBuilder

class TestPGC(unittest.TestCase):
    def test_diff_graph_builds_without_role_annotations(self):
        p=Patch('k','repo','commit','sample.c','int f(int x) { return x; }','int f(int x) { if (x > 0) return x; return 0; }',('CWE-1',),'train')
        g=ProgramGraphBuilder(ast_mode='off').build(p,[])
        self.assertGreater(g.number_of_nodes(),0)
        self.assertEqual(g.graph.get('source_representation','').startswith('bounded diff-derived'),True)
        self.assertTrue(all('phase' in a for _,a in g.nodes(data=True)))

if __name__=='__main__': unittest.main()

class TestManuscriptTripleSchema(unittest.TestCase):
    def test_four_field_phase_triples_are_accepted_and_typed_deterministically(self):
        from cwemap_pipeline import validate_triples, materialize_triple_graph
        payload = {
            "before": [{"head": "upload::filename", "relation": "controls", "tail": "upload::path", "evidence_status": "observed"}],
            "delta": [],
            "after": []
        }
        checked = validate_triples(payload)
        graph = materialize_triple_graph(checked)
        self.assertEqual(graph.nodes["before::upload::filename"]["node_type"], "untrusted_input")
        self.assertEqual(graph.nodes["before::upload::path"]["node_type"], "operation")

    def test_extraction_prompt_uses_manuscript_output_fields(self):
        from cwemap_pipeline import PROMPT
        self.assertIn("Head, Relation, Tail, EvidenceStatus", PROMPT)
        self.assertIn("head, relation, tail, evidence_status", PROMPT)
        self.assertIn("head_type, tail_type", PROMPT)
        self.assertIn("cross_phase_edges", PROMPT)

import unittest
import networkx as nx
from semantic_matching import bounded_semantic_vf2

class Encoder:
    def similarity(self, a,b):
        return 1.0 if a == b else -1.0

class TestTCPEA(unittest.TestCase):
    def test_complete_directed_injective_match(self):
        q, r = nx.MultiDiGraph(), nx.MultiDiGraph()
        for graph, names in ((q,["q1","q2"]),(r,["r1","r2"])):
            graph.add_node(names[0], phase="before", node_type="untrusted_input")
            graph.add_node(names[1], phase="delta", node_type="validation_check")
            graph.add_edge(*names, category="dep", relation="checks", src_phase="before", dst_phase="delta")
        matches, _ = bounded_semantic_vf2(q,r,Encoder(),budget=20)
        self.assertEqual(len(matches),1)
        r.remove_edge("r1","r2")
        r.add_edge("r2","r1",category="dep",relation="checks",src_phase="delta",dst_phase="before")
        self.assertEqual(bounded_semantic_vf2(q,r,Encoder(),budget=20)[0],[])

import unittest
import networkx as nx
from semantic_matching import nerp_score, nerp_weighted_score

class Encoder:
    def similarity(self, a, b):
        return -.4 if "[REL]" in a else .8

class TestNERP(unittest.TestCase):
    def test_normalized_node_edge_means_and_lambda(self):
        q, r = nx.MultiDiGraph(), nx.MultiDiGraph()
        for graph, nodes in ((q, ["q1", "q2"]), (r, ["r1", "r2"])):
            for node in nodes:
                graph.add_node(node, node_type="operation", normalized_entity=node)
            graph.add_edge(*nodes, key=0, relation="reads")
        mapping = {"nodes": {"q1": "r1", "q2": "r2"}, "edges": {("q1","q2",0): ("r1","r2",0)}}
        score, detail = nerp_score(q, r, mapping, Encoder(), .25)
        self.assertAlmostEqual(score, -.1)
        self.assertAlmostEqual(detail["node_similarity_mean"], .8)
        self.assertAlmostEqual(detail["edge_similarity_mean"], -.4)
        self.assertAlmostEqual(nerp_weighted_score(detail, 1), .8)
        self.assertAlmostEqual(nerp_weighted_score(detail, 0), -.4)
        with self.assertRaises(ValueError):
            nerp_weighted_score(detail, 1.1)
        q.remove_edge("q1","q2",0); r.remove_edge("r1","r2",0)
        mapping["edges"] = {}
        for weight in (0,.25,1):
            self.assertAlmostEqual(nerp_score(q,r,mapping,Encoder(),weight)[0], .8)

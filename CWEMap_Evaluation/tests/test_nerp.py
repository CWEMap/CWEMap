import unittest
import networkx as nx
from cwemap_approach import score_mapping

class FixtureEncoder:
    def similarity(self,a,b): return 0.75

class TestNERP(unittest.TestCase):
    def test_local_contrastive_score_is_bounded(self):
        q=nx.MultiDiGraph(); r=nx.MultiDiGraph()
        attrs={'phase':'before','node_kind':'identifier','functional_role':'unknown','action':'','name':'input'}
        q.add_node('q',**attrs); r.add_node('r',**attrs)
        qa={'category':'program','relation':'reads','src_phase':'before','dst_phase':'before'}
        ra=dict(qa)
        q.add_edge('q','q',key='0',**qa); r.add_edge('r','r',key='0',**ra)
        score=score_mapping(q,r,{'q':'r'},{('q','q','0'):('r','r','0')},FixtureEncoder())
        self.assertGreaterEqual(score['nerp_score'],0.0)
        self.assertLessEqual(score['nerp_score'],1.0)
        self.assertEqual(score['nerp_scoring_version'],'v4.4_local_contrastive')

if __name__=='__main__': unittest.main()

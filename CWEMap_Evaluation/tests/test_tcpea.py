import unittest
import networkx as nx
from cwemap_approach import tcpea_align

def graph(prefix):
    g=nx.MultiDiGraph()
    for n,phase in [('a','before'),('b','after')]:
        g.add_node(prefix+n,phase=phase,node_kind='identifier',functional_role='unknown',action='',name=n)
    g.add_edge(prefix+'a',prefix+'b',category='program',relation='calls',src_phase='before',dst_phase='after')
    return g

class TestTCPEA(unittest.TestCase):
    def test_phase_and_relation_preserving_mapping(self):
        maps,status,attempts,reason=tcpea_align(graph('q'),graph('r'),100,10)
        self.assertTrue(maps)
        self.assertIn(status,{'MATCH_EXHAUSTIVE','MAPPING_LIMIT'})
        self.assertGreater(attempts,0)

if __name__=='__main__': unittest.main()

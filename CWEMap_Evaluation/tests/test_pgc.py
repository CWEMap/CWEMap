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

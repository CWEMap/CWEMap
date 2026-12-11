import inspect, unittest
import cwemap_approach as c

class TestLabelIsolation(unittest.TestCase):
    def test_target_matching_and_graph_methods_do_not_read_patch_label(self):
        for fn in (c.ProgramGraphBuilder.build,c.align_target_v4,c.create_retriever):
            src=inspect.getsource(fn)
            self.assertNotIn('.label',src,fn.__name__)

if __name__=='__main__': unittest.main()

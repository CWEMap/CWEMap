import json, tempfile, unittest
from pathlib import Path
from cwemap_approach import Patch, Taxonomy, ROOT

class TestProductionOptionB(unittest.TestCase):
    def test_training_paths_can_add_missing_nodes_and_root_edges(self):
        train=[Patch('t','r','c','f','a','b',('CWE-9','CWE-10'),'train')]
        doc={'children':{ROOT:['CWE-1'],'CWE-1':['CWE-9']}}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'tax.json'; p.write_text(json.dumps(doc))
            tax=Taxonomy(train,taxonomy_json=p)
        self.assertIn('CWE-10',tax.children.get('CWE-9',[]))
        self.assertIn('CWE-9',tax.children.get(ROOT,[]))
        self.assertIn('CWE-10',tax.augmented_nodes)
        self.assertTrue(all(e['provenance']=='training_path_augmentation' for e in tax.augmented_edges))

    def test_cycle_forming_augmentation_is_rejected(self):
        train=[Patch('t','r','c','f','a','b',('CWE-2','CWE-1'),'train')]
        doc={'children':{ROOT:['CWE-1'],'CWE-1':['CWE-2']}}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'tax.json'; p.write_text(json.dumps(doc))
            with self.assertRaises(ValueError): Taxonomy(train,taxonomy_json=p)

if __name__=='__main__': unittest.main()

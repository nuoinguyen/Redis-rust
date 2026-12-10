import unittest
from runtime_footprint import inventory,simulation
class Tests(unittest.TestCase):
    def test_inventory_and_removal(self):
        packages=inventory('libfoo:amd64\t1\tno\tno\tinstalled\nbase\t2\tyes\tno\tinstalled\nprotected\t3\tno\tyes\tinstalled\nold\t1\tno\tno\tconfig-files')
        self.assertNotIn('old',packages)
        self.assertEqual(simulation('Purg libfoo:amd64 [1]',0,packages,set())['status'],'DEPENDENCY_REVIEW')
        for raw,code,required in [('Purg libfoo:amd64 [1]',0,{'libfoo'}),
            ('Remv base [2]',0,set()),('Purg protected [3]',0,set()),
            ('Purg libfoo [1]\nInst replacement [2]',0,set()),('Purg libfoo [1]',1,set()),('',0,set())]:
            self.assertEqual(simulation(raw,code,packages,required)['status'],'BLOCKED')
if __name__=='__main__':unittest.main()

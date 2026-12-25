import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "notebook"))
from research_references import local_references
class ReferenceTests(unittest.TestCase):
    def test_local_index(self):
        self.assertTrue(local_references("secrets"))
        self.assertEqual(local_references("no-such-topic"),[])
        original=local_references()
        original[0]["title"]="Modified"
        self.assertNotEqual(local_references()[0]["title"],"Modified")
if __name__=="__main__":
    unittest.main()

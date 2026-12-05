import unittest
from build import SOURCE_ID,source_id_valid

class SourceVersion(unittest.TestCase):
    def test_exact_upstream_source_id(self): self.assertTrue(source_id_valid(SOURCE_ID))
    def test_version_number_is_insufficient(self): self.assertFalse(source_id_valid('3.54.1'))
    def test_other_commit_rejected(self): self.assertFalse(source_id_valid(SOURCE_ID[:-1]+'0'))
    def test_extra_text_rejected(self): self.assertFalse(source_id_valid(SOURCE_ID+' extra'))

if __name__=='__main__': unittest.main()

import unittest
from cache_gate import BOUND,cache_reasons

class CacheGate(unittest.TestCase):
    def test_exact_total(self): self.assertEqual(cache_reasons(BOUND-4096,4096),[])
    def test_combined_excess(self): self.assertTrue(cache_reasons(BOUND,4096))
    def test_wal_alone(self): self.assertTrue(cache_reasons(0,BOUND+1))
    def test_negative(self): self.assertTrue(cache_reasons(-1,0))
    def test_nan(self): self.assertTrue(cache_reasons(float('nan'),0))
    def test_missing(self): self.assertTrue(cache_reasons(None,0))
    def test_boolean(self): self.assertTrue(cache_reasons(True,0))

if __name__=='__main__': unittest.main()

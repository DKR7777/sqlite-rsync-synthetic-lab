import unittest
from reader_metrics import describe,reader_reasons

class ReaderMetrics(unittest.TestCase):
    def test_percentiles(self):
        d=describe(list(range(1,101)),10)
        self.assertEqual((d['p50_ms'],d['p95_ms'],d['p99_ms'],d['queries_per_second']),(50,95,99,10))
    def test_no_samples_not_success(self): self.assertTrue(reader_reasons(0,0,0,0,True))
    def test_required_coverage(self): self.assertEqual(reader_reasons(0,0,0,100,True),[])
    def test_two_slow_stop(self): self.assertTrue(reader_reasons(0,2,0,100))
    def test_one_slow_not_two(self): self.assertEqual(reader_reasons(0,1,0,100),[])
    def test_stalled_reader(self): self.assertTrue(reader_reasons(0,0,3.01,100))
    def test_content_error(self): self.assertTrue(reader_reasons(1,0,0,100))
    def test_unknown_heartbeat(self): self.assertTrue(reader_reasons(0,0,float('nan'),100))

if __name__=='__main__':unittest.main()

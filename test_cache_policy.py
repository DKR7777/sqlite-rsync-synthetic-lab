import unittest
from cache_policy import cache_reasons,monitor_source,BOUND,LEGACY_BOUND

class CachePolicyTests(unittest.TestCase):
    def test_explicit_bounds(self):
        self.assertEqual(BOUND,64*1024**2);self.assertEqual(LEGACY_BOUND,16*1024**2)
    def test_measured_wal_fits_revised_budget(self):
        self.assertGreater(33902592,LEGACY_BOUND)
        self.assertEqual(cache_reasons(16384,33886208),[])
    def test_bound_is_inclusive_and_still_enforced(self):
        self.assertEqual(cache_reasons(BOUND-4096,4096),[])
        self.assertEqual(cache_reasons(BOUND,4096),['source_residence_over_64MiB'])
    def test_invalid_fails_closed(self):
        for value in (None,True,-1,1.5):self.assertEqual(cache_reasons(value,0),['invalid_cache_measurement'])
    def test_source_is_monitored_from_start_of_every_sql_phase(self):
        for mode in ('fixture','fixture_open','opening','copy','stop','verify_copy','verify_stop'):
            self.assertTrue(monitor_source(mode))
        self.assertFalse(monitor_source('build'))

if __name__=='__main__':unittest.main()

import copy
import unittest
from preflight import GIB, MIB, gate, verify_caps


class Gates(unittest.TestCase):
    def setUp(self):
        self.sample = {"available_bytes":4*GIB, "disk_available_bytes":15*GIB,
                       "pswpout":0, "oom_kill":0, "psi":{"full":{"avg10":0.0}}}
        self.caps = {"cpu.max":"25000 100000", "memory.max":str(384*MIB),
                     "memory.swap.max":"0", "pids.max":"16",
                     "io.max":"8:0 rbps=8388608 wbps=8388608 riops=max wiops=max"}

    def test_exact_reserves(self):
        self.assertEqual(gate(self.sample, initial=True), [])

    def test_disk_one_byte_short(self):
        self.sample["disk_available_bytes"] -= 1
        self.assertIn("disk_below_15_GiB", gate(self.sample, initial=True))

    def test_initial_memory_one_byte_short(self):
        self.sample["available_bytes"] -= 1
        self.assertIn("memory_reserve", gate(self.sample, initial=True))

    def test_runtime_memory_one_byte_short(self):
        self.sample["available_bytes"] = 3*GIB-1
        self.assertIn("memory_reserve", gate(self.sample))

    def test_any_positive_psi(self):
        self.sample["psi"]["full"]["avg10"] = 0.000001
        self.assertIn("global_memory_full_psi_positive", gate(self.sample))

    def test_nan_psi(self):
        self.sample["psi"]["full"]["avg10"] = float("nan")
        self.assertIn("invalid_psi", gate(self.sample))

    def test_swap_delta(self):
        current = copy.deepcopy(self.sample); current["pswpout"] = 1
        self.assertIn("new_swap_out", gate(current, self.sample))

    def test_oom_delta(self):
        current = copy.deepcopy(self.sample); current["oom_kill"] = 1
        self.assertIn("new_oom", gate(current, self.sample))

    def test_correct_readback(self):
        self.assertEqual(verify_caps(self.caps, "8:0"), [])

    def test_cpu_over_limit(self):
        self.caps["cpu.max"] = "50000 100000"
        self.assertIn("cap_mismatch_cpu.max", verify_caps(self.caps, "8:0"))

    def test_memory_over_limit(self):
        self.caps["memory.max"] = str(384*MIB+1)
        self.assertIn("cap_mismatch_memory.max", verify_caps(self.caps, "8:0"))

    def test_swap_not_zero(self):
        self.caps["memory.swap.max"] = "max"
        self.assertIn("cap_mismatch_memory.swap.max", verify_caps(self.caps, "8:0"))

    def test_wrong_io_device(self):
        self.assertIn("io_caps_unverified", verify_caps(self.caps, "8:1"))

    def test_unlimited_write(self):
        self.caps["io.max"] = "8:0 rbps=8388608 wbps=max"
        self.assertIn("io_caps_unverified", verify_caps(self.caps, "8:0"))


if __name__ == "__main__":
    unittest.main()

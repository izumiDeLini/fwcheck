"""v0.9.4: gaming accuracy, deep completeness, My-server toggle."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fwcheck import config, gaming
from fwcheck.tests import ORDER, path, perf, server, stability, tls_sni
from fwcheck.tiers import QUICK_GROUPS

class Gaming094(unittest.TestCase):
    def test_more_probes_second_target(self):
        self.assertEqual(gaming.PROBE_COUNT, 160)
        self.assertEqual(gaming.SECOND_COUNT, 80)
        self.assertEqual(gaming.TCP_SAMPLES, 20)
    def test_render_second_path(self):
        m = gaming.metrics_from_series([40.0]*160)
        out = gaming.render({"target":"1.1.1.1:53/udp","verdict":"ready",
            "disconnect_risk":"low","metrics":m,
            "second_target":"8.8.8.8:53/udp",
            "second_metrics":gaming.metrics_from_series([50.0]*80),
            "tcp":{"rtt_median_ms":45.0,"failures":0}})
        self.assertIn("Second path (8.8.8.8:53/udp)", out)

class Deep094(unittest.TestCase):
    def test_deep_sizes(self):
        self.assertEqual(stability.DEEP_COUNT, 150)
        self.assertEqual(perf.DOWN_BYTES, 10_000_000)
        self.assertEqual(server.DOWN_BYTES, 5_000_000)
        self.assertIn("path", ORDER); self.assertNotIn("path", QUICK_GROUPS)
    def test_large_udp_hint_honest(self):
        class S:
            def settimeout(self,t): pass
            def sendto(self,d,a): pass
            def recvfrom(self,n): return b"x"*100, None
            def close(self): pass
        import logging
        from fwcheck.diaglog import DiagLog
        r = path.large_udp_hint(DiagLog(None), sock_factory=lambda: S())
        self.assertIn("inconclusive", r["hint"])
        self.assertIn("not an MTU", r["note"])

class Toggle094(unittest.TestCase):
    def test_default_on_persisted_off(self):
        d = tempfile.mkdtemp()
        self.assertTrue(config.server_enabled(d))
        config.set_server_enabled(False, d)
        self.assertFalse(config.server_enabled(d))
        config.set_server_enabled(True, d)
        self.assertTrue(config.server_enabled(d))
if __name__ == "__main__":
    unittest.main()

"""Gaming check (v0.8.2): verdict thresholds, metrics, rendering.

Synthetic metrics only — no real network.
"""

import unittest

from fwcheck import gaming


def metrics(loss=0.0, jitter=10.0, median=40.0, p95=80.0, run=0,
            received=80, sent=80):
    return {"sent": sent, "received": received, "loss_pct": loss,
            "jitter_ms": jitter, "rtt_median_ms": median,
            "rtt_p95_ms": p95, "rtt_max_ms": p95,
            "longest_loss_run": run, "longest_stall_s": float(run)}


class TestVerdict(unittest.TestCase):
    def test_ready(self):
        self.assertEqual(gaming.verdict_for(metrics()), "ready")

    def test_iran_field_path_is_risky_not_ready(self):
        # Measured 2026-12-14: loss 0%, jitter 64-71, median ~51, p95 ~221.
        m = metrics(loss=0.0, jitter=71.5, median=50.7, p95=220.8)
        self.assertEqual(gaming.verdict_for(m), "risky")
        self.assertEqual(gaming.disconnect_risk(m, "risky"), "low")

    def test_small_loss_is_risky_with_moderate_risk(self):
        m = metrics(loss=1.2, run=1)
        self.assertEqual(gaming.verdict_for(m), "risky")
        self.assertEqual(gaming.disconnect_risk(m, "risky"), "moderate")

    def test_high_loss_dont_queue(self):
        self.assertEqual(gaming.verdict_for(metrics(loss=6.0, run=1)),
                         "dont_queue")

    def test_high_jitter_dont_queue(self):
        self.assertEqual(gaming.verdict_for(metrics(jitter=90.0)),
                         "dont_queue")

    def test_stall_dont_queue(self):
        self.assertEqual(gaming.verdict_for(metrics(loss=2.5, run=2)),
                         "dont_queue")

    def test_slow_path_dont_queue(self):
        self.assertEqual(gaming.verdict_for(metrics(median=300.0, p95=500.0)),
                         "dont_queue")

    def test_nothing_answered_dont_queue(self):
        m = metrics(loss=100.0, jitter=None, median=None, p95=None,
                    run=80, received=0)
        self.assertEqual(gaming.verdict_for(m), "dont_queue")
        self.assertEqual(gaming.disconnect_risk(m, "dont_queue"), "high")

    def test_ready_boundaries_are_strict(self):
        # jitter exactly 20 / p95 exactly 150: not READY anymore.
        self.assertEqual(gaming.verdict_for(metrics(jitter=20.0)), "risky")
        self.assertEqual(gaming.verdict_for(metrics(p95=150.0)), "risky")


class TestMetricsFromSeries(unittest.TestCase):
    def test_loss_runs_and_stall(self):
        series = [40.0, 42.0, None, None, 45.0, None, 41.0]
        m = gaming.metrics_from_series(series)
        self.assertEqual(m["sent"], 7)
        self.assertEqual(m["received"], 4)
        self.assertEqual(m["loss_pct"], 42.9)
        self.assertEqual(m["longest_loss_run"], 2)
        self.assertEqual(m["longest_stall_s"], 2.0)
        self.assertEqual(m["rtt_max_ms"], 45.0)

    def test_clean_series(self):
        m = gaming.metrics_from_series([30.0] * 80)
        self.assertEqual(m["loss_pct"], 0.0)
        self.assertEqual(m["jitter_ms"], 0.0)
        self.assertEqual(gaming.verdict_for(m), "ready")


class TestRender(unittest.TestCase):
    def _result(self, verdict):
        return {"target": "1.1.1.1:53/udp", "verdict": verdict,
                "disconnect_risk": gaming.disconnect_risk(metrics(), verdict),
                "metrics": metrics(),
                "tcp": {"rtt_median_ms": 45.0, "failures": 0}}

    def test_verdict_first_and_honesty_line(self):
        out = gaming.render(self._result("risky"))
        self.assertLess(out.index("RISKY"), out.index("Packet loss"))
        self.assertIn("not the game server itself", out)
        self.assertIn("Disconnect risk:", out)

    def test_headlines(self):
        self.assertIn("READY", gaming.render(self._result("ready")))
        self.assertIn("DON'T QUEUE",
                      gaming.render(self._result("dont_queue")))

    def test_verdict_line(self):
        line = gaming.verdict_line(self._result("ready"))
        self.assertIn("Last gaming check: READY", line)


if __name__ == "__main__":
    unittest.main()

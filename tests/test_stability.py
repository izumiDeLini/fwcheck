"""v0.8.0/0.8.1: packet loss / jitter probe, scoring, ranking penalty."""

import struct
import unittest
from types import SimpleNamespace

from fwcheck import ranking, recipes, scoring
from fwcheck.tests import stability


class FakeSock:
    """Replies to all but the qids in `drop`, with scripted RTTs."""

    def __init__(self, drop=()):
        self.drop = set(drop)
        self.queue = []
        self.now = 0.0

    def sendto(self, pkt, addr):
        (qid,) = struct.unpack(">H", pkt[:2])
        if qid not in self.drop:
            self.queue.append(struct.pack(">H", qid) + b"\x00" * 10)

    def settimeout(self, _t):
        pass

    def recvfrom(self, _n):
        if not self.queue:
            raise TimeoutError
        return self.queue.pop(0), ("1.1.1.1", 53)

    def close(self):
        pass


LOG = SimpleNamespace(info=lambda *a: None)


class TestStability(unittest.TestCase):
    def test_compute_stats(self):
        s = stability.compute_stats(20, [100.0, 110.0, 90.0])
        self.assertEqual(s["loss_pct"], 85.0)
        self.assertEqual(s["jitter_ms"], 15.0)
        self.assertEqual(s["rtt_median_ms"], 100.0)
        self.assertIsNone(stability.compute_stats(0, []))

    def test_probe_burst_counts_loss(self):
        # Drop 2 of 20 -> 10% loss; fake clock advances 10ms per call.
        ticks = iter(i * 0.01 for i in range(1000))
        sock = FakeSock(drop={0xF000, 0xF001})
        s = stability.probe_burst(
            20, LOG, sock_factory=lambda: sock,
            sleep=lambda _s: None, clock=lambda: next(ticks))
        self.assertEqual(s["sent"], 20)
        self.assertEqual(s["received"], 18)
        self.assertEqual(s["loss_pct"], 10.0)

    def test_score_stability(self):
        self.assertIsNone(scoring.score_stability(None))
        self.assertIsNone(scoring.score_stability({"summary": None}))
        mk = lambda loss, jit=0: {"summary": {"loss_pct": loss, "jitter_ms": jit}}
        self.assertEqual(scoring.score_stability(mk(0)), 100)
        self.assertEqual(scoring.score_stability(mk(5)), 80)
        self.assertEqual(scoring.score_stability(mk(15)), 40)
        self.assertEqual(scoring.score_stability(mk(15, 90)), 20)
        self.assertEqual(scoring.score_stability(mk(30)), 0)
        # v0.8.1 field bug: loss 0, jitter 49, median 1513 ms scored
        # 90. Median RTT is now charged: 100 -10 jitter -40 RTT = 50.
        field = {"summary": {"loss_pct": 0, "jitter_ms": 49.4,
                             "rtt_median_ms": 1513.6}}
        self.assertEqual(scoring.score_stability(field), 50)
        mk_rtt = lambda rtt: {"summary": {"loss_pct": 0, "jitter_ms": 0,
                                          "rtt_median_ms": rtt}}
        self.assertEqual(scoring.score_stability(mk_rtt(50)), 100)
        self.assertEqual(scoring.score_stability(mk_rtt(120)), 90)
        self.assertEqual(scoring.score_stability(mk_rtt(200)), 75)
        self.assertEqual(scoring.score_stability(mk_rtt(400)), 60)

    def _profile(self, loss=None, jitter=0):
        results = {
            "tls": {"summary": {"allowed_ok": True, "blocked_reset": 2,
                                "blocked_timeout": 0, "blocked_ok": 0,
                                "random_outcome": "ok"}},
            "udp": {"summary": {"stun_ok": 1, "stun_total": 2,
                                "quic_responded": True},
                    "quic": {"1.1.1.1": {"responded": True},
                             "8.8.8.8": {"responded": False}}},
            "perf": {"download": {"complete": True}},
        }
        if loss is not None:
            results["stability"] = {"target": "1.1.1.1:53/udp",
                                    "summary": {"loss_pct": loss,
                                                "jitter_ms": jitter}}
        return {"results": results, "scores": {}, "mode": "normal-filtered"}

    def test_no_stability_group_scores_unchanged(self):
        rows = {r["id"]: r["score"] for r in ranking.rank_methods(self._profile())}
        self.assertEqual(rows["vless-reality-grpc"], 90)
        self.assertEqual(rows["hysteria2"], 30)
        self.assertEqual(rows["wireguard"], 25)

    def test_loss_penalizes_udp_more_than_tcp(self):
        rows = {r["id"]: r["score"]
                for r in ranking.rank_methods(self._profile(loss=20, jitter=60))}
        self.assertEqual(rows["vless-reality-grpc"], 86)   # 90 - 4
        self.assertEqual(rows["hysteria2"], 15)            # 30 - 10 - 5 jitter
        self.assertEqual(rows["wireguard"], 10)            # 25 - 10 - 5
        self.assertEqual(rows["vless-ws-cdn"], 46)         # 50 - 4

    def test_loss_advisories(self):
        adv = recipes.recommend(self._profile(loss=20))["advisories"]
        self.assertTrue(any("Severe packet loss" in a for a in adv))
        adv = recipes.recommend(self._profile(loss=8))["advisories"]
        self.assertTrue(any("Packet loss measured" in a for a in adv))
        adv = recipes.recommend(self._profile(loss=2))["advisories"]
        self.assertFalse(any("packet loss" in a.lower() for a in adv))


if __name__ == "__main__":
    unittest.main()


class TestAllMethodsV081(unittest.TestCase):
    """v0.8.1: ranking covers all current transports/protocols."""

    def _filtered(self):
        return {"results": {
            "tls": {"summary": {"allowed_ok": True, "blocked_reset": 2,
                                "blocked_timeout": 0, "blocked_ok": 0,
                                "random_outcome": "ok"}},
            "udp": {"summary": {"stun_ok": 1, "stun_total": 2,
                                "quic_responded": True},
                    "quic": {"1.1.1.1": {"responded": True},
                             "8.8.8.8": {"responded": False}}},
            "perf": {"download": {"complete": True}},
            "server": {"reachable": True},
            "web": {"sites": {"a.com": {"verdict": "reachable", "stages": {
                "tcp": {"outcome": "ok"}, "tls": {"outcome": "ok"}}}}},
        }, "scores": {}, "mode": "normal-filtered"}

    def test_all_methods_present_and_capped(self):
        rows = ranking.rank_methods(self._filtered())
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(len(rows), 29)  # 34 total, 5 deep-only hidden (no tier)
        self.assertEqual(rows[0]["id"], "vless-reality-grpc")
        self.assertEqual(by_id["vless-reality-grpc"]["score"], 90)
        # New rows: honest caps on a filtered profile.
        self.assertEqual(by_id["shadowtls"]["score"], 55)
        self.assertEqual(by_id["amneziawg"]["score"], 35)
        self.assertEqual(by_id["tuic"]["score"], 25)
        self.assertEqual(by_id["naiveproxy"]["score"], 45)
        self.assertEqual(by_id["vless-tls-tcp"]["score"], 40)
        self.assertEqual(by_id["trojan-tls"]["score"], 40)
        self.assertEqual(by_id["anytls"]["score"], 40)
        self.assertEqual(by_id["vless-tls-ws"]["score"], 35)
        self.assertEqual(by_id["vless-tls-httpupgrade"]["score"], 35)
        self.assertEqual(by_id["vmess-ws-tls"]["score"], 35)
        self.assertEqual(by_id["vless-mkcp"]["score"], 20)
        self.assertEqual(by_id["plain-proxy"]["score"], 30)
        # Nothing new outranks REALITY; TLS rows below Shadowsocks.
        for r in rows[3:]:
            self.assertLess(r["score"], 90)
        self.assertLess(by_id["vless-tls-tcp"]["score"],
                        by_id["shadowsocks"]["score"])
        # Every row names its core.
        for r in rows:
            self.assertTrue(any(k in r["note"] for k in
                                ("Xray", "sing-box", "both cores", "app-specific")),
                            r["id"])

    def test_open_network_tls_family_scores_higher(self):
        prof = self._filtered()
        prof["results"]["tls"]["summary"].update(
            {"blocked_reset": 0, "blocked_ok": 2})
        by_id = {r["id"]: r["score"] for r in ranking.rank_methods(prof)}
        self.assertEqual(by_id["vless-tls-tcp"], 60)
        self.assertEqual(by_id["shadowtls"], 65)
        self.assertLess(by_id["vless-tls-tcp"], by_id["vless-reality-grpc"] + 1)

    def test_recipes_partial_for_new_methods(self):
        out = recipes.recommend(self._filtered())
        by_id = {r["id"]: r for r in out["recommendations"]}
        for rid in ("tuic", "amneziawg", "shadowtls"):
            self.assertIn(rid, by_id)
            self.assertEqual(by_id[rid]["confidence"], "partial")

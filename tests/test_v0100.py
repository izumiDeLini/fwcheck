"""v0.10.0: 34 methods, deep-only emergency rows, expert log."""

import unittest

from fwcheck import ranking
from fwcheck.tests import expert


def profile(tier="full"):
    return {
        "tier": tier,
        "results": {
            "web": {"sites": {"a.com": {
                "verdict": "reachable",
                "stages": {"tcp": {"outcome": "ok"},
                           "tls": {"outcome": "ok"}}}}},
            "tls": {"summary": {"allowed_ok": True, "blocked_reset": 1,
                                "blocked_timeout": 0,
                                "random_outcome": "ok"}},
            "udp": {"summary": {"stun_ok": 2, "stun_total": 2,
                                "quic_responded": True},
                    "quic": {"1.1.1.1": {"responded": True},
                             "8.8.8.8": {"responded": True}}},
            "services": {"summary": {"ssh_ok": True}},
            "expert": {
                "staged": {"died_at": None, "steps_completed": 9,
                           "suspected_packet_limit": False},
                "dns_tunnel": {"ok": True},
                "icmp": {"ok": True},
            },
            "stability": {"summary": {"loss_pct": 0, "jitter_ms": 5}},
        },
    }


class TestMethods34(unittest.TestCase):
    def test_34_methods(self):
        self.assertEqual(len(ranking.METHODS), 34)

    def test_new_ids_present(self):
        ids = {m[0] for m in ranking.METHODS}
        for mid in ("ssh-tunnel", "snell", "openvpn", "masque", "xdrive",
                    "mieru", "ikev2", "openconnect", "dns-tunnel",
                    "icmp-tunnel", "naiveproxy-h3", "v2ray-quic",
                    "v2ray-http"):
            self.assertIn(mid, ids)

    def test_deep_ranking_all_34(self):
        rows = ranking.rank_methods(profile("full"))
        self.assertEqual(len(rows), 34)

    def test_quick_hides_deep_only(self):
        prof = profile("quick")
        del prof["results"]["expert"]  # quick never runs expert group
        rows = ranking.rank_methods(prof)
        ids = {r["id"] for r in rows}
        self.assertTrue(ids.isdisjoint(ranking.DEEP_ONLY_IDS))
        self.assertEqual(len(rows), 34 - len(ranking.DEEP_ONLY_IDS))

    def test_emergency_caps(self):
        rows = {r["id"]: r for r in ranking.rank_methods(profile())}
        self.assertEqual(rows["dns-tunnel"]["score"], 25)
        self.assertEqual(rows["icmp-tunnel"]["score"], 20)
        self.assertLessEqual(rows["masque"]["score"], 40)
        self.assertLessEqual(rows["ikev2"]["score"], 30)
        self.assertEqual(rows["ssh-tunnel"]["score"], 50)

    def test_unmeasured_not_guessed(self):
        rows = ranking.rank_methods({"tier": "full", "results": {}})
        self.assertTrue(all(r["score"] is None for r in rows))


class TestExpertLog(unittest.TestCase):
    def test_details_fields(self):
        details = ranking.method_details(profile())
        self.assertEqual(len(details), 34)
        for d in details:
            for key in ("status", "reason", "cap", "cap_reason",
                        "sub_scores", "evidence", "loss_penalty"):
                self.assertIn(key, d)
            self.assertIn(d["status"],
                          ("works", "partial", "blocked", "not measured"))

    def test_render_details(self):
        text = ranking.render_method_details(
            ranking.method_details(profile()))
        self.assertIn("Expert per-protocol log", text)
        self.assertIn("DNS tunnel", text)


class TestStagedClassify(unittest.TestCase):
    def test_packet_limit_signature(self):
        suspected, why = expert.classify_death(6, "body_read_2", "reset")
        self.assertTrue(suspected)
        self.assertIn("packet-count", why)

    def test_timeout_inconclusive(self):
        suspected, why = expert.classify_death(6, "tls_handshake", "timeout")
        self.assertFalse(suspected)
        self.assertIn("inconclusive", why)

    def test_survived(self):
        suspected, _ = expert.classify_death(16, None, None)
        self.assertFalse(suspected)


if __name__ == "__main__":
    unittest.main()


class TestLowScoreIsNotBlocked(unittest.TestCase):
    """Field run 2026-12-27: QUIC answered, 20% loss, yet QUIC methods
    were logged "blocked — measured evidence shows this path failing"."""

    def test_loss_never_turns_evidence_into_blocked(self):
        prof = profile(tier="quick")
        prof["results"]["udp"]["summary"]["stun_ok"] = 1
        prof["results"]["stability"]["summary"] = {"loss_pct": 20,
                                                   "jitter_ms": 21}
        for d in ranking.method_details(prof):
            if d["status"] == "blocked":
                self.assertFalse(d["raw_score_before_loss_penalty"], d["label"])
            if d["score"] is not None and d["score"] < 20 \
                    and d["raw_score_before_loss_penalty"]:
                self.assertEqual(d["status"], "partial", d["label"])
                self.assertIn("not proof of blocking", d["reason"])

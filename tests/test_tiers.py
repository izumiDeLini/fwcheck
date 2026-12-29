"""Unit tests for v0.7.0: tiers, manual parsing, ranking, My server,
admin nudge, and the quick-mode group parameters.

No live network: group behaviour is checked with mocked probes and
local test servers; the quick-tier target sets and the ranking
formulas are checked against fabricated profiles.
"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fwcheck import config, i18n, menu, ranking, recipes, report, scoring, tiers
from fwcheck.tests import ORDER, dns_checks, perf, server, services, tls_sni, udp, web_steps

from test_core import _LocalControlServer, _NullLog


def _ctx(**kw):
    ctx = SimpleNamespace(log=_NullLog(), quick=False, server_url=None, sites=None)
    ctx.__dict__.update(kw)
    return ctx


class _FakeSocket:
    """A socket stand-in: recv() returns the queued chunks in order."""

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.sent = []

    def settimeout(self, timeout):
        pass

    def recv(self, n):
        return self._chunks.pop(0) if self._chunks else b""

    def sendall(self, data):
        self.sent.append(data)

    def close(self):
        pass


def _filtered_profile():
    """A compact stand-in for the real 2026-12-07 field profile."""
    return {
        "mode": "normal-filtered",
        "scores": {"dns_health": 15, "tls_freedom": 52,
                   "udp_liveness": 100, "real_throughput": 100},
        "results": {
            "dns": {"canary": {"system_poisoned_domains": [
                "youtube.com", "instagram.com", "x.com", "telegram.org"]}},
            "tls": {"summary": {"allowed_ok": True, "blocked_ok": 0,
                                "blocked_reset": 4, "blocked_timeout": 0,
                                "random_outcome": "ok", "none_outcome": "ok"},
                    "probes": {}},
            "perf": {"download": {"complete": True, "stalled": False,
                                  "mbps": 5.8, "max_gap_s": 0.4},
                     "upload": {"mbps": 0.7}},
            "udp": {"summary": {"stun_ok": 2, "stun_total": 2,
                                "quic_responded": True, "quic_vn_confirmed": True},
                    # Like the real field profiles: QUIC answers on
                    # 1.1.1.1 and times out on 8.8.8.8 (partial, not full).
                    "quic": {"1.1.1.1": {"responded": True},
                             "8.8.8.8": {"responded": False}}},
            "web": {"sites": {
                "example.com": {"verdict": "reachable",
                                "stages": {"tcp": {"outcome": "ok"}}},
                "youtube.com": {"verdict": "blocked_at_tls",
                                "stages": {"tcp": {"outcome": "ok"}}},
                "telegram.org": {"verdict": "blocked_at_tcp",
                                 "stages": {"tcp": {"outcome": "timeout"}}},
            }},
            "server": {"reachable": True,
                       "download": {"complete": False, "stalled": True},
                       "upload": {"complete": False, "stalled": True}},
        },
    }


class TestQuickTargets(unittest.TestCase):
    def test_quick_sites_cover_ordinary_use(self):
        for site in ("instagram.com", "telegram.org", "whatsapp.com",
                     "youtube.com", "x.com", "tiktok.com",
                     "chatgpt.com", "claude.ai", "gemini.google.com",
                     "grok.com", "google.com", "wikipedia.org",
                     "mail.google.com"):
            self.assertIn(site, tiers.QUICK_SITES)
        self.assertEqual(len(tiers.QUICK_SITES), len(set(tiers.QUICK_SITES)))

    def test_quick_groups(self):
        self.assertEqual(tiers.QUICK_GROUPS,
                         ["dns", "tls", "perf", "udp", "stability", "web", "server"])
        self.assertEqual(tiers.QUICK_DOWN_BYTES, 500_000)
        self.assertEqual(tiers.QUICK_UP_BYTES, 100_000)


class TestManualParsing(unittest.TestCase):
    def test_plain_domains_default_to_443(self):
        targets, invalid = tiers.parse_manual_targets("example.com, example.org")
        self.assertEqual(targets, [("example.com", 443), ("example.org", 443)])
        self.assertEqual(invalid, [])

    def test_explicit_ports(self):
        targets, invalid = tiers.parse_manual_targets("example.com:8443, example.org:443")
        self.assertEqual(targets, [("example.com", 8443), ("example.org", 443)])
        self.assertEqual(invalid, [])

    def test_invalid_entries_reported_not_dropped_silently(self):
        targets, invalid = tiers.parse_manual_targets(
            "example.com, bad port:xx, no-dot, example.org:99999, :443")
        self.assertEqual(targets, [("example.com", 443)])
        self.assertEqual(
            invalid, ["bad port:xx", "no-dot", "example.org:99999", ":443"])

    def test_empty_input_is_empty(self):
        self.assertEqual(tiers.parse_manual_targets(""), ([], []))
        self.assertEqual(tiers.parse_manual_targets(" , "), ([], []))


class TestRanking(unittest.TestCase):
    def test_filtered_profile_ranking(self):
        rows = ranking.rank_methods(_filtered_profile())
        by_id = {r["id"]: r for r in rows}
        # Reality: handshakes complete and the camouflage is viable
        # (90). The stalled control-server download is NOT charged:
        # it is throttling on the path to that one server, not
        # evidence against the transport (v0.7.1). Reality must top
        # the ranking: the recipe engine's top recommendation on
        # this profile is vless-reality, and the ranking must not
        # contradict it.
        self.assertEqual(by_id["vless-reality-grpc"]["score"], 90)
        self.assertEqual(by_id["vless-reality-xhttp"]["score"], 90)
        self.assertEqual(by_id["vless-reality-tcp"]["score"], 90)
        # QUIC answered on 1 of 2 endpoints + both STUN: 40 (v0.7.5
        # cap — a QUIC reply is not a Hysteria2 handshake).
        self.assertEqual(by_id["hysteria2"]["score"], 40)
        # WireGuard: both STUN -> 40, capped below Hysteria2 (v0.7.6:
        # STUN proves only generic UDP, no WG-shaped packet was sent).
        self.assertEqual(by_id["wireguard"]["score"], 40)
        # WS+CDN: download complete + TLS ok -> 50, capped (v0.7.6:
        # no WebSocket upgrade was measured).
        self.assertEqual(by_id["vless-ws-cdn"]["score"], 50)
        # Shadowsocks: server reachable on its custom port raises TCP
        # evidence to 0.9; UDP 2/2 -> 80 * (0.85*0.9 + 0.15) = 73.
        self.assertEqual(by_id["shadowsocks"]["score"], 73)
        self.assertEqual(rows[0]["id"], "vless-reality-grpc")
        # Hysteria2 and WireGuard tie at their caps (40); display
        # order keeps WireGuard last.
        self.assertEqual(rows[-1]["id"], "plain-proxy")  # v0.8.1: plain proxy is last resort

    def test_open_network_ranks_reality_first(self):
        prof = _filtered_profile()
        prof["results"]["tls"]["summary"].update(
            blocked_reset=0, blocked_timeout=0, blocked_ok=0)
        prof["results"]["server"]["download"] = {"complete": True, "stalled": False}
        rows = ranking.rank_methods(prof)
        self.assertEqual(rows[0]["id"], "vless-reality-grpc")
        self.assertEqual(rows[0]["score"], 90)
        self.assertEqual(rows[0]["verdict"], "excellent")

    def test_unmeasured_groups_are_not_measured(self):
        rows = ranking.rank_methods({"results": {"dns": {}}})
        self.assertTrue(all(r["score"] is None for r in rows))
        self.assertTrue(all(r["verdict"] == "not measured" for r in rows))
        text = ranking.render_ranking(rows)
        self.assertIn("not measured", text)
        self.assertNotIn("Best for you", text)

    def test_legacy_server_stall_does_not_lower_reality(self):
        # v0.6.0 profiles have no "stalled" key — complete=False plus
        # an error is the same fact — but since v0.7.1 a stalled
        # control-server download is not charged against REALITY at
        # all: it is throttling on the path to that one server.
        prof = _filtered_profile()
        prof["results"]["server"]["download"] = {
            "complete": False, "error": "TimeoutError", "received_bytes": 0}
        rows = ranking.rank_methods(prof)
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["vless-reality-grpc"]["score"], 90)

    def test_stalled_perf_download_does_not_lower_transport_scores(self):
        # v0.7.4: the 2026-12-07 15:02 quick field run had a stalled
        # perf download (mode "throttled", 0.542 Mbps) and the ranking
        # charged it against REALITY only (90 -> 70) while
        # Shadowsocks carried no such penalty, so the recipe's #1
        # (vless-reality, measured) ranked below Shadowsocks. A stall
        # is network-level throttling — it hits every transport
        # equally and cannot rank one below another. It stays visible
        # in the mode and the throughput score, not in the scores.
        prof = _filtered_profile()
        prof["mode"] = "throttled"
        prof["scores"]["real_throughput"] = 65
        prof["results"]["perf"]["download"] = {
            "complete": True, "stalled": True, "mbps": 0.542,
            "max_gap_s": 3.05}
        rows = ranking.rank_methods(prof)
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["vless-reality-grpc"]["score"], 90)
        self.assertEqual(by_id["vless-ws-cdn"]["score"], 50)
        self.assertEqual(rows[0]["id"], "vless-reality-grpc")

    def test_render_bars_and_best(self):
        text = ranking.render_ranking(ranking.rank_methods(_filtered_profile()))
        self.assertIn("█", text)
        self.assertIn("Best for you: VLESS + REALITY (gRPC)", text)
        self.assertIn("90%", text)

    def test_render_bars_stay_aligned_for_long_labels(self):
        # Field report 2026-12-24: the two longest labels overflowed
        # the fixed 26-char column and their bars shifted right.
        text = ranking.render_ranking(ranking.rank_methods(_filtered_profile()))
        bar_columns = {line.index("[█") if "[█" in line else line.index("[░")
                       for line in text.splitlines() if "%" in line}
        self.assertEqual(len(bar_columns), 1)

    def test_partial_quic_scores_below_full(self):
        prof = _filtered_profile()
        rows = ranking.rank_methods(prof)
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["hysteria2"]["score"], 40)
        prof["results"]["udp"]["quic"]["8.8.8.8"] = {"responded": True}
        rows = ranking.rank_methods(prof)
        by_id = {r["id"]: r for r in rows}
        # Full QUIC + both STUN hits the v0.7.5 cap: 50, never more —
        # the handshake itself was not measured.
        self.assertEqual(by_id["hysteria2"]["score"], 50)

    def test_hysteria2_capped_quic_reply_is_not_a_handshake(self):
        # v0.7.5 regression (field run 2026-12-14, Iran): QUIC
        # answered on 1.1.1.1, one STUN server replied, and the old
        # formula scored Hysteria2 60% "fair" — yet the real
        # Hysteria2 field test (2026-12-11) gave no ping from Iran
        # on UDP 443 or 8443. A version-negotiation reply from a
        # famous anycast IP is not a handshake to an arbitrary
        # server, so the score is capped at 50 like WireGuard's.
        def hy2(udp):
            rows = ranking.rank_methods({"results": {"udp": udp}})
            return {r["id"]: r for r in rows}["hysteria2"]["score"]
        # The 2026-12-14 field shape: QUIC 1 of 2, STUN 1 of 2 -> 30.
        self.assertEqual(hy2({
            "summary": {"stun_ok": 1, "stun_total": 2,
                        "quic_responded": True},
            "quic": {"1.1.1.1": {"responded": True},
                     "8.8.8.8": {"responded": False}}}), 30)
        # STUN only -> 15; neither -> 0.
        self.assertEqual(hy2({
            "summary": {"stun_ok": 2, "stun_total": 2,
                        "quic_responded": False},
            "quic": {"1.1.1.1": {"responded": False},
                     "8.8.8.8": {"responded": False}}}), 15)
        self.assertEqual(hy2({
            "summary": {"stun_ok": 0, "stun_total": 2,
                        "quic_responded": False},
            "quic": {"1.1.1.1": {"responded": False},
                     "8.8.8.8": {"responded": False}}}), 0)

    def test_field_2026_12_14_ranking_is_realistic(self):
        # v0.7.6 regression, shapes from the maintainer's 2026-12-14 Iran
        # profiles (quick + deep): REALITY 90, Shadowsocks above
        # WS+CDN, WS+CDN capped at 50, Hysteria2 30, WireGuard 25.
        # Field truth: gRPC+REALITY best, Shadowsocks works well,
        # TLS WebSocket strangled, Hysteria2 no ping, plain
        # WireGuard handshake unmeasured/identifiable.
        def profile(sites_tcp_ok, sites_total):
            sites = {}
            for i in range(sites_total):
                ok = i < sites_tcp_ok
                sites[f"s{i}.example"] = {
                    "verdict": "reachable" if ok else "blocked_at_tcp",
                    "stages": {"tcp": {"outcome": "ok" if ok else "timeout"},
                               "tls": {"outcome": "ok" if ok else "error"}}}
            return {"results": {
                "tls": {"summary": {"allowed_ok": True, "blocked_reset": 4,
                                    "blocked_timeout": 0,
                                    "random_outcome": "ok"}, "probes": {}},
                "perf": {"download": {"complete": True, "stalled": False,
                                      "mbps": 8.556, "max_gap_s": 0.24},
                         "upload": {"mbps": 0.59}},
                "udp": {"summary": {"stun_ok": 1, "stun_total": 2,
                                    "quic_responded": True},
                        "quic": {"1.1.1.1": {"responded": True},
                                 "8.8.8.8": {"responded": False}}},
                "web": {"sites": sites},
                "server": {"reachable": True,
                           "download": {"complete": False, "stalled": True},
                           "upload": {"complete": False, "stalled": True}},
            }}
        for tcp_ok, total, ss in ((12, 13, 69), (6, 7, 67)):
            rows = ranking.rank_methods(profile(tcp_ok, total))
            by_id = {r["id"]: r["score"] for r in rows}
            self.assertEqual(by_id["vless-reality-grpc"], 90)
            self.assertEqual(by_id["shadowsocks"], ss)
            self.assertEqual(by_id["vless-ws-cdn"], 50)
            self.assertEqual(by_id["hysteria2"], 30)
            self.assertEqual(by_id["wireguard"], 25)
            self.assertGreater(by_id["shadowsocks"], by_id["vless-ws-cdn"])

    def test_subscores_do_not_overclaim_on_field_shape(self):
        # v0.7.6: deep field shape must not claim throughput 100
        # (upload 0.59 Mbps, both own-server transfers stalled),
        # UDP liveness must reflect partial QUIC + partial STUN,
        # quick TLS freedom must not tank on probe count, and
        # unmeasured DoH/DoT must not be scored as unreachable.
        perf = {"download": {"complete": True, "max_gap_s": 0.24,
                             "mbps": 8.556},
                "upload": {"mbps": 0.59}}
        server = {"download": {"stalled": True}, "upload": {"stalled": True}}
        self.assertEqual(scoring.score_perf(perf, server), 60)
        udp = {"summary": {"stun_ok": 1, "stun_total": 2,
                           "quic_responded": True},
               "quic": {"1.1.1.1": {"responded": True},
                        "8.8.8.8": {"responded": False}}}
        self.assertEqual(scoring.score_udp(udp), 60)
        quick_tls = {"summary": {"allowed_ok": False, "blocked_ok": 0,
                                 "blocked_reset": 2, "blocked_timeout": 0,
                                 "random_outcome": "ok"}}
        web = {"sites": {"google.com": {"stages": {"tls": {"outcome": "ok"}}}}}
        self.assertEqual(scoring.score_tls(quick_tls, web), 32)
        deep_tls = {"summary": {"allowed_ok": True, "blocked_ok": 0,
                                "blocked_reset": 4, "blocked_timeout": 0,
                                "random_outcome": "ok"}}
        self.assertEqual(scoring.score_tls(deep_tls, web), 52)

    def test_web_tls_completions_lift_reality_score(self):
        # TLS matrix alone says the handshake is dead (allowed probe
        # reset); the web group says five names completed TLS. The
        # web evidence must win: the score is 90, not 20.
        prof = {
            "results": {
                "tls": {"summary": {"allowed_ok": False, "blocked_reset": 1,
                                    "blocked_timeout": 0, "random_outcome": "ok"},
                        "probes": {}},
                "web": {"sites": {
                    "a.example": {"verdict": "blocked_at_tls",
                                  "stages": {"tls": {"outcome": "error"}}},
                    "b.example": {"verdict": "reachable",
                                  "stages": {"tls": {"outcome": "ok"}}},
                    "c.example": {"verdict": "reachable",
                                  "stages": {"tls": {"outcome": "ok"}}},
                }},
                "perf": {"download": {"complete": True, "stalled": False}},
            },
        }
        rows = ranking.rank_methods(prof)
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["vless-reality-grpc"]["score"], 90)
        prof["results"].pop("web")
        rows = ranking.rank_methods(prof)
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["vless-reality-grpc"]["score"], 20)

    def test_random_sni_timeout_does_not_tank_reality(self):
        # v0.7.7 regression, exact field shape 2026-12-14 quick scan:
        # random SNI probe timed out once, blocked names reset, but
        # allowed sites completed TLS in the web group. A timeout is
        # inconclusive; REALITY stays 90. An active reset of the
        # random name is punishment evidence: 60. Timeout with no
        # web corroboration: inconclusive middle, 75.
        def prof(random_outcome, web_ok):
            sites = {}
            for i in range(7):
                sites[f"ok{i}.example"] = {
                    "verdict": "reachable",
                    "stages": {"tls": {"outcome": "ok" if web_ok else "error"}}}
            for i in range(5):
                sites[f"blocked{i}.example"] = {
                    "verdict": "blocked_at_tls",
                    "stages": {"tls": {"outcome": "error"}}}
            return {"results": {
                "tls": {"summary": {"allowed_ok": not web_ok,
                                    "blocked_reset": 2,
                                    "blocked_timeout": 0,
                                    "random_outcome": random_outcome},
                        "probes": {}},
                "web": {"sites": sites}}}
        def reality(p):
            rows = ranking.rank_methods(p)
            return {r["id"]: r["score"] for r in rows}["vless-reality-grpc"]
        self.assertEqual(reality(prof("timeout", True)), 90)
        self.assertEqual(reality(prof("reset", True)), 60)
        self.assertEqual(reality(prof("timeout", False)), 75)
        self.assertEqual(reality(prof("ok", True)), 90)


def _load_archived(name):
    """Real field profiles live outside the repo; skip when absent."""
    path = os.path.expanduser(
        "~/workspace/goals/open-source-firewall-diagnostic-app-for-iranian-users/"
        f"hidden_files/{name}")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class TestArchivedProfiles(unittest.TestCase):
    def test_quick_profile_recipe_is_reality(self):
        # v0.7.1 bug 1: the first v0.7.0 quick run showed 8 of 13
        # sites blocked and DNS poisoning, yet the recipe said
        # "most-transports — no filtering signature was measured".
        prof = _load_archived("last-profile-2026-12-07-v070-quick.json")
        if prof is None:
            self.skipTest("archived quick profile not present")
        out = recipes.recommend(prof)
        ids = [r["id"] for r in out["recommendations"]]
        self.assertNotIn("most-transports", ids)
        first = out["recommendations"][0]
        self.assertEqual(first["id"], "vless-reality")
        self.assertEqual(first["confidence"], "measured")
        self.assertIn("google.com", first["params"]["camouflage_sni_candidates"])

    def test_quick_profile_ranks_reality_first(self):
        # v0.7.1 bug 2: the same profile ranked REALITY at 16% poor
        # because the short matrix's single allowed probe had reset.
        prof = _load_archived("last-profile-2026-12-07-v070-quick.json")
        if prof is None:
            self.skipTest("archived quick profile not present")
        rows = ranking.rank_methods(prof)
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["vless-reality-grpc"]["score"], 90)
        self.assertEqual(rows[0]["id"], "vless-reality-grpc")
        self.assertEqual(by_id["shadowsocks"]["score"], 74)

    def test_deep_profiles_rank_reality_first(self):
        # Every deep field profile: the recipe's top recommendation
        # is vless-reality, so the ranking must agree.
        for name in ("last-profile-2026-12-07-v070-deep.json",
                     "last-profile-2026-12-07-v061.json",
                     "last-profile-2026-12-07-v060.json",
                     "last-profile-2026-12-07-v050.json"):
            prof = _load_archived(name)
            if prof is None:
                self.skipTest(f"archived profile {name} not present")
            out = recipes.recommend(prof)
            self.assertEqual(out["recommendations"][0]["id"], "vless-reality",
                             name)
            rows = ranking.rank_methods(prof)
            self.assertEqual(rows[0]["id"], "vless-reality-grpc", name)
            self.assertGreaterEqual(rows[0]["score"], 40, name)

    def test_ranking_agrees_with_recipe_on_both_field_profiles(self):
        # v0.7.1 follow-up: the two 2026-12-07 field runs (quick
        # 14:25, deep 14:32) both had recipe top vless-reality while
        # the ranking put REALITY at 16%/42% and Hysteria2 on top.
        # The ranking must agree with the recipe engine's top
        # recommendation on the same profile.
        for name in ("last-profile-2026-12-07-v070-quick.json",
                     "last-profile-2026-12-07-v070-deep.json"):
            prof = _load_archived(name)
            if prof is None:
                self.skipTest(f"archived profile {name} not present")
            out = recipes.recommend(prof)
            self.assertEqual(out["recommendations"][0]["id"], "vless-reality",
                             name)
            rows = ranking.rank_methods(prof)
            self.assertTrue(rows[0]["id"].startswith("vless-reality"), name)
            self.assertGreaterEqual(rows[0]["score"], 85, name)


    def test_v073_throttled_quick_profile_ranks_reality_first(self):
        # v0.7.4 regression: the 2026-12-07 15:02 quick run had a
        # stalled perf download (mode "throttled"); the recipe ranked
        # vless-reality #1 (measured) but the ranking put Shadowsocks
        # on top at 76% and REALITY at 70% — the stall penalty was
        # charged against REALITY only. The v0.7.1 agreement test
        # passed only because no archived profile had a stalled perf
        # download.
        prof = _load_archived("last-profile-2026-12-07-v073-quick.json")
        if prof is None:
            self.skipTest("archived v0.7.3 quick profile not present")
        self.assertEqual(prof["mode"], "throttled")
        self.assertTrue(prof["results"]["perf"]["download"]["stalled"])
        out = recipes.recommend(prof)
        self.assertEqual(out["recommendations"][0]["id"], "vless-reality")
        rows = ranking.rank_methods(prof)
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["vless-reality-grpc"]["score"], 90)
        self.assertEqual(rows[0]["id"], "vless-reality-grpc")
        self.assertGreaterEqual(rows[0]["score"], 85)


class TestConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_load_round_trip(self):
        config.save_config({"server_url": "https://example.test:8443"}, self.state_dir)
        self.assertEqual(
            config.load_config(self.state_dir),
            {"server_url": "https://example.test:8443"})

    def test_load_missing_or_broken_is_empty(self):
        self.assertEqual(config.load_config(self.state_dir), {})
        with open(os.path.join(self.state_dir, "config.json"), "w") as fh:
            fh.write("{not json")
        self.assertEqual(config.load_config(self.state_dir), {})

    def test_validate_server_url(self):
        self.assertTrue(config.validate_server_url("https://example.test:8443"))
        self.assertTrue(config.validate_server_url("http://127.0.0.1:8443/"))
        for bad in ("", "example.test", "ftp://example.test", "https://",
                    "https://exa mple.test", None, 42):
            self.assertFalse(config.validate_server_url(bad))

    def test_resolve_precedence(self):
        self.assertEqual(
            config.resolve_server_url(state_dir=self.state_dir), server.DEFAULT_URL)
        config.save_config({"server_url": "https://saved.test:8443"}, self.state_dir)
        self.assertEqual(
            config.resolve_server_url(state_dir=self.state_dir),
            "https://saved.test:8443")
        self.assertEqual(
            config.resolve_server_url("https://flag.test:8443", self.state_dir),
            "https://flag.test:8443")

    def test_set_server_url_requires_live_health(self):
        with mock.patch.object(
                server, "health_check",
                return_value={"ok": False, "error": "URLError", "status": None}):
            ok, detail = config.set_server_url("https://dead.test:8443", self.state_dir)
            self.assertFalse(ok)
            self.assertEqual(config.load_config(self.state_dir), {})
        with mock.patch.object(
                server, "health_check",
                return_value={"ok": True, "status": 200, "version": "0.1.0"}):
            ok, detail = config.set_server_url("https://live.test:8443/", self.state_dir)
            self.assertTrue(ok)
            self.assertEqual(
                config.load_config(self.state_dir)["server_url"],
                "https://live.test:8443")
        ok, detail = config.set_server_url("not-a-url", self.state_dir)
        self.assertFalse(ok)
        self.assertEqual(detail, "invalid")

    def test_clear_server_url(self):
        config.save_config({"server_url": "https://x.test:8443"}, self.state_dir)
        config.clear_server_url(self.state_dir)
        self.assertEqual(config.load_config(self.state_dir), {})


class TestServerLightMode(unittest.TestCase):
    def test_quick_server_skips_transfers(self):
        srv = _LocalControlServer(
            os.path.join(os.path.dirname(__file__), "..", "server", "fwcheck-server.py"))
        try:
            result = server.run(_ctx(quick=True, server_url=srv.url))
        finally:
            srv.stop()
        self.assertTrue(result["reachable"])
        self.assertEqual(result["page_status"], 200)
        self.assertIsNone(result["download"])
        self.assertIsNone(result["upload"])


class TestQuickGroupParams(unittest.TestCase):
    def test_perf_quick_uses_small_sizes(self):
        seen = {}

        def fake_download(log, nbytes=perf.DOWN_BYTES):
            seen["down"] = nbytes
            return {"complete": True, "mbps": 1.0, "max_gap_s": 0.0}

        def fake_upload(log, nbytes=perf.UP_BYTES):
            seen["up"] = nbytes
            return {"mbps": 1.0}

        with mock.patch.object(perf, "download_test", fake_download), \
                mock.patch.object(perf, "upload_test", fake_upload):
            perf.run(_ctx(quick=True))
        self.assertEqual(seen, {"down": 500_000, "up": 100_000})
        with mock.patch.object(perf, "download_test", fake_download), \
                mock.patch.object(perf, "upload_test", fake_upload):
            perf.run(_ctx(quick=False))
        self.assertEqual(seen, {"down": perf.DOWN_BYTES, "up": perf.UP_BYTES})

    def test_dns_quick_is_one_pass_no_doh_dot(self):
        calls = []

        def fake_query(server_ip, domain, timeout=3.0):
            calls.append((server_ip, domain))
            return [], None, None

        with mock.patch.object(dns_checks, "query_udp", fake_query), \
                mock.patch.object(dns_checks, "system_resolvers", return_value=[]), \
                mock.patch.object(dns_checks, "probe_doh",
                                  side_effect=AssertionError("DoH must not run")), \
                mock.patch.object(dns_checks, "probe_dot",
                                  side_effect=AssertionError("DoT must not run")):
            result = dns_checks.run(_ctx(quick=True))
        self.assertEqual(set(result["resolvers"]), {"1.1.1.1"})
        # One attempt per canary domain, no retry.
        self.assertEqual(len(calls), 7)
        self.assertEqual(result["doh"], {})
        self.assertEqual(result["dot"], {})

    def test_tls_quick_is_short_matrix(self):
        probed = []

        def fake_probe(ip, sni, log):
            probed.append(sni)
            return {"outcome": "ok"}

        with mock.patch.object(tls_sni, "probe_sni", fake_probe):
            result = tls_sni.run(_ctx(quick=True))
        self.assertEqual(
            {p for p in probed if not p.startswith("nx-")},
            set(tls_sni.ALLOWED_SNI) | {tls_sni.BLOCKED_SNI[0], tls_sni.BLOCKED_SNI[1]})
        self.assertNotIn("<none>", result["probes"])
        self.assertIsNone(result["summary"]["none_outcome"])

    def test_web_uses_given_targets_and_ports(self):
        seen = []

        def fake_check(host, log, port=443, **kw):
            seen.append((host, port))
            return {"stages": {}, "verdict": "reachable"}

        with mock.patch.object(web_steps, "check_site", fake_check):
            result = web_steps.run(
                _ctx(sites=[("example.com", 8443), "example.org"]))
        self.assertEqual(seen, [("example.com", 8443), ("example.org", 443)])
        self.assertEqual(set(result["sites"]), {"example.com:8443", "example.org"})


class TestQuickUdp(unittest.TestCase):
    """v0.7.3: the quick tier measures UDP in light mode, so Hysteria2
    and WireGuard get real scores in the quick ranking instead of
    "not measured". Same endpoints as the deep scan, one attempt
    each, no retries, short timeout — the quick scan stays ~1 minute.
    """

    def test_quick_udp_uses_short_timeout_one_attempt_each(self):
        seen = {"stun": [], "quic": []}

        def fake_stun(host, port, log, timeout=None):
            seen["stun"].append((host, port, timeout))
            return {"ok": True}

        def fake_quic(ip, port, log, timeout=None):
            seen["quic"].append((ip, port, timeout))
            return {"responded": True, "version_negotiation": True}

        with mock.patch.object(udp, "probe_stun", fake_stun), \
                mock.patch.object(udp, "probe_quic", fake_quic):
            udp.run(_ctx(quick=True))
        self.assertEqual(len(seen["stun"]), 2)  # one attempt per server
        self.assertEqual(len(seen["quic"]), 2)  # one attempt per endpoint
        self.assertTrue(all(t == udp.LIGHT_TIMEOUT for _, _, t in seen["stun"]))
        self.assertTrue(all(t == udp.LIGHT_TIMEOUT for _, _, t in seen["quic"]))
        self.assertLess(udp.LIGHT_TIMEOUT, udp.TIMEOUT)

        seen["stun"].clear()
        seen["quic"].clear()
        with mock.patch.object(udp, "probe_stun", fake_stun), \
                mock.patch.object(udp, "probe_quic", fake_quic):
            udp.run(_ctx(quick=False))
        self.assertTrue(all(t == udp.TIMEOUT for _, _, t in seen["stun"]))
        self.assertTrue(all(t == udp.TIMEOUT for _, _, t in seen["quic"]))

    def test_quick_scan_records_udp_and_scores_it(self):
        """End-to-end wiring with mocked groups: the quick profile
        carries real udp results, a udp_liveness score, and ranked
        Hysteria2/WireGuard scores (not "not measured")."""
        canned = {
            "dns": {"canary": {"system_poisoned_domains": ["youtube.com"],
                               "system_failed_domains": [], "control_ok": True},
                    "resolvers": {"1.1.1.1": {
                        "youtube.com": {"poisoned": True, "ips": ["10.10.34.36"]},
                        "example.com": {"poisoned": False, "ips": ["1.2.3.4"]}}},
                    "doh": {}, "dot": {}},
            "tls": {"summary": {"allowed_ok": False, "blocked_reset": 2,
                                "blocked_timeout": 0, "blocked_ok": 0,
                                "random_outcome": "ok", "none_outcome": None},
                    "probes": {}},
            "perf": {"download": {"complete": True, "stalled": False,
                                  "mbps": 3.7, "max_gap_s": 0.1},
                     "upload": {"mbps": 0.5}},
            "udp": {"summary": {"stun_ok": 2, "stun_total": 2,
                                "quic_responded": True, "quic_vn_confirmed": True},
                    "stun": {"stun.l.google.com:19302": {"ok": True},
                             "stun.cloudflare.com:3478": {"ok": True}},
                    "quic": {"1.1.1.1": {"responded": True},
                             "8.8.8.8": {"responded": False}}},
            "web": {"sites": {
                "youtube.com": {"verdict": "blocked_at_tls",
                                "stages": {"tcp": {"outcome": "ok"},
                                           "tls": {"outcome": "error"}}},
                "google.com": {"verdict": "reachable",
                               "stages": {"tcp": {"outcome": "ok"},
                                          "tls": {"outcome": "ok"},
                                          "http": {"outcome": "ok", "status": 200}}}},
                    "summary": {"reachable": 1, "blocked": {"blocked_at_tls": 1},
                                "control_reachable": 1, "blocked_reachable": 0}},
            "server": {"reachable": True, "health_ok": True, "page_status": 200,
                       "download": None, "upload": None,
                       "tls": {"tls_version": "TLSv1.3"}},
            "stability": {"target": "1.1.1.1:53/udp",
                          "summary": {"sent": 20, "received": 20,
                                      "loss_pct": 0.0, "jitter_ms": 2.0,
                                      "rtt_median_ms": 40.0, "rtt_p95_ms": 55.0}},
        }
        fakes = {gid: SimpleNamespace(run=lambda ctx, r=r: r)
                 for gid, r in canned.items()}
        with mock.patch.dict(menu.GROUPS, fakes):
            prof = menu.run_groups(tiers.QUICK_GROUPS, quick=True, tier="quick")
        self.assertEqual(prof["tier"], "quick")
        self.assertEqual(prof["results"]["udp"]["summary"]["stun_ok"], 2)
        # Partial QUIC (1 of 2 endpoints) is not full liveness (v0.7.6).
        self.assertEqual(prof["scores"]["udp_liveness"], 80)
        rows = {r["id"]: r for r in ranking.rank_methods(prof)}
        # Partial QUIC (1 of 2 endpoints) + both STUN: 40 (v0.7.5
        # cap), not "not measured".
        self.assertEqual(rows["hysteria2"]["score"], 40)
        self.assertEqual(rows["wireguard"]["score"], 40)
        self.assertEqual(rows["vless-reality-grpc"]["score"], 90)
        rec_ids = [r["id"] for r in prof["recipes"]["recommendations"]]
        self.assertIn("hysteria2", rec_ids)
        self.assertIn("wireguard", rec_ids)
        self.assertEqual(prof["recipes"]["recommendations"][0]["id"], "vless-reality")
        self.assertIn("UDP: STUN ok=2/2; QUIC response=yes",
                      report.render_quick(prof))

    def test_quick_summary_shows_udp_line(self):
        prof = _filtered_profile()
        prof["tier"] = "quick"
        out = report.render_quick(prof)
        self.assertIn("UDP: STUN ok=2/2; QUIC response=yes", out)

    def test_quick_summary_without_udp_omits_line(self):
        """Legacy quick profiles (v0.7.2 and older) have no udp group;
        the summary must not crash or invent a line for them."""
        prof = _filtered_profile()
        prof["tier"] = "quick"
        del prof["results"]["udp"]
        out = report.render_quick(prof)
        self.assertNotIn("UDP:", out)


class TestServicesGroup(unittest.TestCase):
    """v0.7.3: the deep scan covers registries, dev/cloud services and
    the plain protocols (SSH, git, SMTP). Deep only — the quick tier
    does not run this group."""

    def test_services_in_deep_only(self):
        self.assertIn("services", ORDER)
        self.assertNotIn("services", tiers.QUICK_GROUPS)

    def test_https_targets_cover_registries_and_dev(self):
        seen = []

        def fake_check(host, log):
            seen.append(host)
            return {"verdict": "reachable", "stages": {}}

        with mock.patch.object(services, "check_site", fake_check), \
                mock.patch.object(services, "probe_ssh", return_value={"ok": True}), \
                mock.patch.object(services, "probe_git", return_value={"ok": True}), \
                mock.patch.object(services, "probe_smtp",
                                  return_value={"ok": True, "starttls_advertised": True}):
            result = services.run(_ctx())
        self.assertEqual(seen, services.REGISTRIES + services.DEV_SERVICES)
        self.assertEqual(set(result["https"]),
                         set(services.REGISTRIES + services.DEV_SERVICES))
        self.assertEqual(result["summary"]["registries_reachable"], 7)
        self.assertEqual(result["summary"]["registries_total"], 7)
        self.assertEqual(result["summary"]["dev_reachable"], 4)
        self.assertEqual(result["summary"]["dev_total"], 4)

    def test_ssh_banner_parsed(self):
        sock = _FakeSocket([b"SSH-2.0-babeld-1.2.3\r\n"])
        with mock.patch("socket.create_connection", return_value=sock):
            result = services.probe_ssh(_NullLog())
        self.assertTrue(result["ok"])
        self.assertTrue(result["banner"].startswith("SSH-2.0"))

    def test_ssh_no_banner_is_not_ok(self):
        sock = _FakeSocket([b""])
        with mock.patch("socket.create_connection", return_value=sock):
            result = services.probe_ssh(_NullLog())
        self.assertFalse(result["ok"])

    def test_ssh_connect_failure(self):
        with mock.patch("socket.create_connection",
                        side_effect=OSError("refused")):
            result = services.probe_ssh(_NullLog())
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "OSError")

    def test_smtp_banner_ehlo_starttls(self):
        sock = _FakeSocket([
            b"220 smtp.gmail.com ESMTP\r\n",
            b"250-smtp.gmail.com at your service\r\n250-STARTTLS\r\n250 SMTPUTF8\r\n",
            b"220 2.0.0 Ready to start TLS\r\n",
        ])
        with mock.patch("socket.create_connection", return_value=sock):
            result = services.probe_smtp(_NullLog())
        self.assertTrue(result["ok"])
        self.assertTrue(result["starttls_advertised"])
        self.assertTrue(result["starttls_ok"])
        self.assertIn(b"EHLO fwcheck\r\n", sock.sent)
        self.assertIn(b"STARTTLS\r\n", sock.sent)

    def test_smtp_no_starttls_advertised(self):
        sock = _FakeSocket([
            b"220 smtp.gmail.com ESMTP\r\n",
            b"250 smtp.gmail.com\r\n",
        ])
        with mock.patch("socket.create_connection", return_value=sock):
            result = services.probe_smtp(_NullLog())
        self.assertTrue(result["ok"])
        self.assertFalse(result["starttls_advertised"])
        self.assertIsNone(result["starttls_ok"])
        self.assertNotIn(b"STARTTLS\r\n", sock.sent)

    def test_git_connect_ok_and_failure(self):
        sock = _FakeSocket([])
        with mock.patch("socket.create_connection", return_value=sock):
            self.assertTrue(services.probe_git(_NullLog())["ok"])
        with mock.patch("socket.create_connection",
                        side_effect=OSError("refused")):
            result = services.probe_git(_NullLog())
        self.assertFalse(result["ok"])

    def test_report_shows_services_line(self):
        prof = {
            "mode": "normal-filtered",
            "scores": {"dns_health": 15},
            "results": {"services": {"summary": {
                "registries_reachable": 7, "registries_total": 7,
                "dev_reachable": 3, "dev_total": 4,
                "ssh_ok": True, "git_ok": True,
                "smtp_ok": True, "smtp_starttls": True}}},
            "recipes": None,
        }
        out = report.render(prof)
        self.assertIn("Services: registries 7/7 reachable; dev 3/4 reachable; "
                      "SSH ok; git ok; SMTP ok, STARTTLS advertised", out)

    def test_report_without_services_omits_line(self):
        prof = {"mode": "normal-filtered", "scores": {"dns_health": 15},
                "results": {}, "recipes": None}
        self.assertNotIn("Services:", report.render(prof))


class TestMenuStrings(unittest.TestCase):
    def test_admin_tip_and_menu_strings(self):
        en = i18n.load("en")
        self.assertIn("run as admin", en["admin_tip"])
        self.assertIn("standard tests still run fully", en["admin_tip"])
        self.assertEqual(en["main_3"], "Settings")  # v0.9.3: no Commercial
        self.assertNotIn("main_4", en)
        self.assertFalse(any(k.startswith("commercial_") for k in en))
        for key in ("main_1", "main_2", "main_3", "personal_1", "personal_2",
                    "personal_3", "personal_4", "personal_5", "settings_1", "settings_2",
                    "server_guide", "manual_prompt", "ranking_title"):
            self.assertIn(key, en)

    def test_is_admin_returns_bool(self):
        self.assertIsInstance(menu.is_admin(), bool)


class TestRankingAfterScan(unittest.TestCase):
    """v0.7.2: the ranking appears right at the end of a scan, not only
    via Personal -> Last results. The post-scan ranking and Last
    results must show the same rows — one computation, two call sites.
    """

    def _drive_personal(self, inputs, profile):
        with mock.patch.object(menu, "run_groups", return_value=profile), \
                mock.patch.object(menu, "_export"), \
                mock.patch.object(menu, "_pause"), \
                mock.patch.object(menu, "_load_last", return_value=None), \
                mock.patch("builtins.input", side_effect=inputs), \
                io.StringIO() as buf, redirect_stdout(buf):
            menu._personal_menu()
            return buf.getvalue()

    def test_quick_scan_shows_ranking(self):
        prof = _filtered_profile()
        prof["tier"] = "quick"
        out = self._drive_personal(["1", "0"], prof)
        self.assertIn("Quick result", out)
        self.assertIn("Connection methods", out)
        self.assertLess(out.index("Quick result"), out.index("Connection methods"))
        self.assertIn("VLESS + REALITY (gRPC)", out)
        self.assertNotIn("diagnostic log", out)  # v0.8.7: JSON only

    def test_deep_scan_shows_ranking(self):
        prof = _filtered_profile()
        prof["tier"] = "full"
        prof["results"]["dns"]["doh"] = {}
        prof["results"]["dns"]["dot"] = {}
        out = self._drive_personal(["2", "0"], prof)
        self.assertIn("Result summary", out)
        self.assertIn("Connection methods", out)
        self.assertLess(out.index("Result summary"), out.index("Connection methods"))
        self.assertIn("VLESS + REALITY (gRPC)", out)

    def test_last_results_still_works(self):
        prof = _filtered_profile()
        with mock.patch.object(menu, "_load_last", return_value=prof), \
                mock.patch.object(menu, "_pause"), \
                mock.patch("builtins.input", side_effect=["6", "0"]), \
                io.StringIO() as buf, redirect_stdout(buf):
            menu._personal_menu()
            out = buf.getvalue()
        self.assertIn("Connection methods", out)
        self.assertIn("VLESS + REALITY (gRPC)", out)

    def test_post_scan_ranking_matches_last_results(self):
        prof = _filtered_profile()
        prof["tier"] = "full"
        with mock.patch.object(menu, "_load_last", return_value=prof):
            with io.StringIO() as buf1, redirect_stdout(buf1):
                menu._show_ranking(prof)
                after_scan = buf1.getvalue()
            with io.StringIO() as buf2, redirect_stdout(buf2):
                menu._show_ranking()
                last_results = buf2.getvalue()
        self.assertEqual(after_scan, last_results)

    def test_flag_mode_quick_shows_ranking(self):
        prof = _filtered_profile()
        prof["tier"] = "quick"
        prof["created_at"] = "2026-12-07T14:25:15+01:00"
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(menu, "run_groups", return_value=prof), \
                mock.patch.object(menu, "STATE_DIR", tmp), \
                mock.patch.object(menu, "LAST_PROFILE", os.path.join(tmp, "last-profile.json")), \
                io.StringIO() as buf, redirect_stdout(buf):
            self.assertEqual(menu.main(["--quick"]), 0)
            out = buf.getvalue()
        self.assertIn("Quick result", out)
        self.assertIn("Connection methods", out)
        self.assertLess(out.index("Quick result"), out.index("Connection methods"))

    def test_flag_mode_explicit_log_still_passed_through(self):
        # v0.8.7: menu/flag runs create no .log by default, but an
        # explicit --log (scripts) still gets the diagnostic log.
        prof = _filtered_profile()
        prof["tier"] = "quick"
        prof["created_at"] = "2026-12-07T14:25:15+01:00"
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(menu, "run_groups", return_value=prof) as rg, \
                mock.patch.object(menu, "STATE_DIR", tmp), \
                mock.patch.object(menu, "LAST_PROFILE", os.path.join(tmp, "last-profile.json")), \
                io.StringIO() as buf, redirect_stdout(buf):
            log_path = os.path.join(tmp, "run.log")
            self.assertEqual(menu.main(["--quick", "--log", log_path]), 0)
            self.assertEqual(rg.call_args.kwargs["log_path"], log_path)
            self.assertIn("Diagnostic log saved to", buf.getvalue())
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(menu, "run_groups", return_value=prof) as rg, \
                mock.patch.object(menu, "STATE_DIR", tmp), \
                mock.patch.object(menu, "LAST_PROFILE", os.path.join(tmp, "last-profile.json")), \
                io.StringIO() as buf, redirect_stdout(buf):
            self.assertEqual(menu.main(["--quick"]), 0)
            self.assertIsNone(rg.call_args.kwargs["log_path"])
            self.assertNotIn("Diagnostic log", buf.getvalue())
            self.assertEqual([f for f in os.listdir(tmp) if f.endswith(".log")], [])

    def test_flag_mode_full_shows_ranking(self):
        prof = _filtered_profile()
        prof["tier"] = "full"
        prof["created_at"] = "2026-12-07T14:32:48+01:00"
        prof["results"]["dns"]["doh"] = {}
        prof["results"]["dns"]["dot"] = {}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(menu, "run_groups", return_value=prof), \
                mock.patch.object(menu, "STATE_DIR", tmp), \
                mock.patch.object(menu, "LAST_PROFILE", os.path.join(tmp, "last-profile.json")), \
                io.StringIO() as buf, redirect_stdout(buf):
            self.assertEqual(menu.main(["--full"]), 0)
            out = buf.getvalue()
        self.assertIn("Result summary", out)
        self.assertIn("Connection methods", out)
        self.assertLess(out.index("Result summary"), out.index("Connection methods"))


if __name__ == "__main__":
    unittest.main()

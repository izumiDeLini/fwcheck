"""Unit tests for the pure logic: DNS parsing, scoring, i18n, profile."""

import ipaddress
import os
import socket
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fwcheck import i18n, profile, recipes, report, scoring
from fwcheck.tests import dns_checks, path as path_checks, server, udp, web_steps


def _fake_packet(ips):
    """Build a minimal valid DNS response with A answers for example.com."""
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, len(ips), 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    answers = b""
    for ip in ips:
        answers += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + ipaddress.IPv4Address(ip).packed
    return header + question + answers


class TestDnsParsing(unittest.TestCase):
    def test_parse_a_records(self):
        ips, rcode = dns_checks._parse_a_records(_fake_packet(["1.2.3.4", "5.6.7.8"]))
        self.assertEqual(ips, ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(rcode, 0)

    def test_poison_detection(self):
        self.assertTrue(dns_checks._is_poisoned(["10.10.34.34"]))
        self.assertFalse(dns_checks._is_poisoned(["1.2.3.4"]))


class TestDnsScoring(unittest.TestCase):
    def _dns(self, poisoned=(), failed=(), control_ok=True, clean_public=True, doh=1, dot=0):
        entry = lambda ips, poi: {"ips": ips, "poisoned": poi, "rtt_ms": 10, "error": None}
        system = {}
        for d in dns_checks.CANARY_BLOCKED:
            system[d] = entry([], True) if d in poisoned else (entry([], False) if d in failed else entry(["1.1.1.1"], False))
        for d in dns_checks.CANARY_CONTROL:
            system[d] = entry(["1.1.1.1"] if control_ok else [], False)
        pub = {d: entry(["1.1.1.1"], False) for d in dns_checks.CANARY_BLOCKED + dns_checks.CANARY_CONTROL}
        return {
            "resolvers": {"system": system, "1.1.1.1": pub if clean_public else {d: entry([], True) for d in pub}},
            "canary": {
                "system_poisoned_domains": list(poisoned),
                "system_failed_domains": list(failed),
                "control_ok": control_ok,
            },
            "doh": {"cloudflare": {"ok": bool(doh)}},
            "dot": {"1.1.1.1": {"ok": bool(dot)}},
        }

    def test_clean_network_scores_high(self):
        self.assertGreaterEqual(scoring.score_dns(self._dns()), 85)

    def test_poisoned_network_scores_low(self):
        s = scoring.score_dns(self._dns(poisoned=dns_checks.CANARY_BLOCKED))
        self.assertLessEqual(s, 40)


class TestTlsScoring(unittest.TestCase):
    def _tls(self, allowed_ok=True, ok=0, reset=4, timeout=0, random_outcome="ok"):
        return {"summary": {
            "allowed_ok": allowed_ok, "blocked_ok": ok, "blocked_reset": reset,
            "blocked_timeout": timeout, "random_outcome": random_outcome,
            "none_outcome": "ok",
        }}

    def test_open_network_scores_100(self):
        self.assertEqual(scoring.score_tls(self._tls(ok=4, reset=0)), 100)

    def test_sni_filtering_scores_low(self):
        self.assertLessEqual(scoring.score_tls(self._tls()), 55)

    def test_broken_control_scores_very_low(self):
        self.assertLessEqual(scoring.score_tls(self._tls(allowed_ok=False, reset=0)), 40)


class TestUdpAndPerf(unittest.TestCase):
    def test_stun_response_validation(self):
        pkt, tid = udp._stun_request()
        resp = struct.pack(">HHI", 0x0101, 0, udp.STUN_MAGIC) + tid + b"\x00" * 8
        self.assertTrue(udp.is_stun_response(resp, tid))
        self.assertFalse(udp.is_stun_response(pkt, tid))  # a request is not a response
        self.assertFalse(udp.is_stun_response(b"\x01\x01", tid))

    def test_version_negotiation_detection(self):
        vn = bytes([0xC0]) + struct.pack(">I", 0) + b"\x08" + b"\x00" * 16
        self.assertTrue(udp.is_version_negotiation(vn))
        not_vn = bytes([0xC0]) + struct.pack(">I", 0x00000001) + b"\x08" + b"\x00" * 16
        self.assertFalse(udp.is_version_negotiation(not_vn))

    def test_udp_scoring(self):
        alive = {"summary": {"stun_ok": 2, "stun_total": 2, "quic_responded": True}}
        dead = {"summary": {"stun_ok": 0, "stun_total": 2, "quic_responded": False}}
        self.assertEqual(scoring.score_udp(alive), 100)
        self.assertEqual(scoring.score_udp(dead), 0)

    def test_perf_scoring(self):
        good = {"download": {"complete": True, "max_gap_s": 0.2, "mbps": 40.0},
                "upload": {"mbps": 8.0}}
        strangled = {"download": {"complete": False, "max_gap_s": 6.0, "mbps": 0.4},
                     "upload": {"mbps": 0.05}}
        self.assertEqual(scoring.score_perf(good), 100)
        self.assertLessEqual(scoring.score_perf(strangled), 10)

    def test_throttled_mode_wins_over_filtered(self):
        results = {
            "dns": {"canary": {"control_ok": True, "system_poisoned_domains": ["x.com"]}},
            "perf": {"download": {"stalled": True}},
        }
        self.assertEqual(scoring.mode_label(results, {}), "throttled")


class TestReferenceChoice(unittest.TestCase):
    def _entry(self, answered):
        e = {}
        for d in dns_checks.CANARY_CONTROL:
            e[d] = {"ips": ["1.2.3.4"] if d in answered else [], "poisoned": False,
                    "rtt_ms": 10, "error": None if d in answered else "TimeoutError"}
        for d in dns_checks.CANARY_BLOCKED:
            e[d] = {"ips": [], "poisoned": True, "rtt_ms": 10, "error": None}
        return e

    def test_healthy_secondary_wins_over_flaky_reference(self):
        # The 2026-12-06 field case: 1.1.1.1 timed out on 2 of 3 control
        # domains while 8.8.8.8 answered all — network is NOT whitelist.
        resolvers = {
            "1.1.1.1": self._entry({"example.com"}),
            "8.8.8.8": self._entry(set(dns_checks.CANARY_CONTROL)),
        }
        ref, ok = dns_checks.choose_reference(resolvers)
        self.assertEqual(ref, "8.8.8.8")
        self.assertTrue(ok)

    def test_all_flaky_is_control_dead(self):
        resolvers = {
            "1.1.1.1": self._entry({"example.com"}),
            "8.8.8.8": self._entry(set()),
        }
        _ref, ok = dns_checks.choose_reference(resolvers)
        self.assertFalse(ok)

    def test_whitelist_needs_both_planes_dead(self):
        dns = {"canary": {"control_ok": False, "system_poisoned_domains": ["x.com"]}}
        tls_alive = {"summary": {"allowed_ok": True, "blocked_reset": 4, "blocked_timeout": 0}}
        tls_dead = {"summary": {"allowed_ok": False, "blocked_reset": 0, "blocked_timeout": 0}}
        self.assertEqual(scoring.mode_label({"dns": dns, "tls": tls_alive}, {}), "normal-filtered")
        self.assertEqual(scoring.mode_label({"dns": dns, "tls": tls_dead}, {}), "whitelist-or-blackout")


class TestRecipes(unittest.TestCase):
    def _iran_like(self):
        return {
            "mode": "normal-filtered",
            "scores": {"dns_health": 15, "tls_freedom": 52, "udp_liveness": 100,
                       "real_throughput": 100, "bypass_capability": None},
            "results": {
                "dns": {
                    "canary": {"system_poisoned_domains": ["youtube.com", "x.com"],
                               "control_ok": True},
                    "doh": {"cloudflare": {"ok": False}},
                    "dot": {"1.1.1.1": {"ok": False}},
                },
                "tls": {
                    "summary": {"allowed_ok": True, "blocked_reset": 4, "blocked_timeout": 0},
                    "probes": {
                        "one.one.one.one": {"kind": "allowed", "outcome": "reset"},
                        "www.cloudflare.com": {"kind": "allowed", "outcome": "ok"},
                    },
                },
                "perf": {"download": {"stalled": False, "complete": True}, "upload": {"mbps": 0.714}},
                "udp": {"summary": {"quic_responded": True, "stun_ok": 2}},
            },
        }

    def test_reality_first_with_measured_winning_sni(self):
        out = recipes.recommend(self._iran_like())
        first = out["recommendations"][0]
        self.assertEqual(first["id"], "vless-reality")
        self.assertEqual(first["confidence"], "measured")
        # only the name that actually won the matrix may be proposed
        self.assertEqual(first["params"]["camouflage_sni_candidates"], ["www.cloudflare.com"])
        ids = [r["id"] for r in out["recommendations"]]
        self.assertIn("hysteria2", ids)
        # v0.7.5: a QUIC version-negotiation reply is not a real
        # Hysteria2 handshake, so confidence is partial, not measured.
        hy2 = next(r for r in out["recommendations"] if r["id"] == "hysteria2")
        self.assertEqual(hy2["confidence"], "partial")
        self.assertTrue(any("handshake was not measured" in n
                            for n in hy2["notes"]))
        self.assertTrue(any("resolvers will not help" in a for a in out["advisories"]))

    def test_whitelist_mode_leads_with_dns_tunnel(self):
        p = self._iran_like()
        p["mode"] = "whitelist-or-blackout"
        out = recipes.recommend(p)
        self.assertEqual(out["recommendations"][0]["id"], "dns-tunnel")
        self.assertEqual(out["recommendations"][0]["confidence"], "untested")

    def test_throttled_blocks_cdn_recommendation(self):
        p = self._iran_like()
        p["results"]["perf"]["download"]["stalled"] = True
        out = recipes.recommend(p)
        ids = [r["id"] for r in out["recommendations"]]
        self.assertNotIn("vless-ws-cdn", ids)
        self.assertTrue(any("CDN-fronted" in a for a in out["advisories"]))

    def _web_site(self, verdict, tls_outcome=None, http_status=None):
        stages = {}
        if tls_outcome is not None:
            stages["tls"] = {"outcome": tls_outcome}
        if http_status is not None:
            stages["http"] = {"outcome": "ok", "status": http_status}
        return {"verdict": verdict, "stages": stages}

    def test_web_blocking_means_reality_not_most_transports(self):
        # v0.7.1 bug 1: web blocking is a filtering signature. A
        # profile whose TLS matrix says nothing (allowed probe reset)
        # but whose web check shows blocks and TLS completions must
        # get the measured vless-reality recommendation, not
        # "most-transports".
        p = self._iran_like()
        p["results"]["tls"]["summary"] = {
            "allowed_ok": False, "blocked_reset": 2, "blocked_timeout": 0,
            "random_outcome": "ok", "none_outcome": None}
        p["results"]["tls"]["probes"] = {
            "one.one.one.one": {"kind": "allowed", "outcome": "reset"},
            "youtube.com": {"kind": "blocked", "outcome": "reset"},
            "instagram.com": {"kind": "blocked", "outcome": "reset"},
        }
        p["results"]["web"] = {"sites": {
            "youtube.com": self._web_site("blocked_at_tls", "error"),
            "instagram.com": self._web_site("blocked_at_tls", "error"),
            "google.com": self._web_site("reachable", "ok", 200),
            "claude.ai": self._web_site("reachable", "ok", 302),
        }}
        out = recipes.recommend(p)
        ids = [r["id"] for r in out["recommendations"]]
        self.assertNotIn("most-transports", ids)
        first = out["recommendations"][0]
        self.assertEqual(first["id"], "vless-reality")
        self.assertEqual(first["confidence"], "measured")
        self.assertIn("google.com", first["params"]["camouflage_sni_candidates"])
        self.assertIn("claude.ai", first["params"]["camouflage_sni_candidates"])

    def test_poisoning_counts_as_filtering_signature(self):
        # DNS poisoning alone must never produce "no filtering
        # signature was measured". With a stalled download and no
        # other transport evidence, the answer is a partial
        # vless-reality that keeps the full-scan note.
        p = self._iran_like()
        p["results"]["tls"]["summary"] = {
            "allowed_ok": True, "blocked_reset": 0, "blocked_timeout": 0,
            "random_outcome": "ok", "none_outcome": None}
        p["results"]["tls"]["probes"] = {}
        p["results"]["perf"]["download"]["stalled"] = True
        p["results"].pop("udp")
        out = recipes.recommend(p)
        ids = [r["id"] for r in out["recommendations"]]
        self.assertNotIn("most-transports", ids)
        first = out["recommendations"][0]
        self.assertEqual(first["id"], "vless-reality")
        self.assertEqual(first["confidence"], "partial")
        self.assertIn("run the full scan for a firmer verdict", first["notes"])

    def test_open_network_still_says_most_transports(self):
        # The fallback must survive: with no filtering signature at
        # all, "most-transports" is still the honest answer.
        p = self._iran_like()
        p["results"]["dns"]["canary"]["system_poisoned_domains"] = []
        p["results"]["dns"]["doh"] = {"cloudflare": {"ok": True}}
        p["results"]["tls"]["summary"] = {
            "allowed_ok": True, "blocked_reset": 0, "blocked_timeout": 0,
            "random_outcome": "ok", "none_outcome": "ok"}
        p["results"]["tls"]["probes"] = {
            "www.cloudflare.com": {"kind": "allowed", "outcome": "ok"}}
        p["results"].pop("udp")
        out = recipes.recommend(p)
        ids = [r["id"] for r in out["recommendations"]]
        self.assertIn("vless-ws-cdn", ids)
        self.assertNotIn("most-transports", ids)
        p["results"]["perf"]["download"]["stalled"] = True
        out = recipes.recommend(p)
        self.assertEqual(out["recommendations"][0]["id"], "most-transports")
        self.assertIn("no filtering signature was measured",
                      out["recommendations"][0]["reasons"][0])


class TestQuickSummary(unittest.TestCase):
    def _quick_profile(self):
        return {
            "results": {
                "web": {"sites": {
                    "google.com": {"verdict": "reachable", "stages": {
                        "tls": {"outcome": "ok"},
                        "http": {"outcome": "ok", "status": 200}}},
                    "gemini.google.com": {"verdict": "blocked_at_http", "stages": {
                        "tls": {"outcome": "ok"},
                        "http": {"outcome": "ok", "status": 403}}},
                    "youtube.com": {"verdict": "blocked_at_tls", "stages": {
                        "tls": {"outcome": "error"}}},
                }},
                "dns": {"canary": {"system_poisoned_domains": ["youtube.com"]}},
                "server": {"reachable": True},
            },
            "recipes": {"recommendations": [
                {"id": "vless-reality", "confidence": "measured",
                 "reasons": ["SNI filtering measured: 2 blocked name(s)"]}]},
        }

    def test_refused_site_note_keeps_verdict(self):
        text = report.render_quick(self._quick_profile())
        self.assertIn("gemini.google.com (HTTP 403)", text)
        self.assertIn("the site itself refused", text)
        self.assertIn("youtube.com (blocked_at_tls)", text)

    def test_best_line_uses_recomputed_recipes(self):
        # The stored recipes in a v0.7.0 quick profile still say
        # most-transports; a fresh recommendation must say reality.
        import json

        path = os.path.expanduser(
            "~/workspace/goals/open-source-firewall-diagnostic-app-for-iranian-users/"
            "hidden_files/last-profile-2026-12-07-v070-quick.json")
        if not os.path.exists(path):
            self.skipTest("archived quick profile not present")
        with open(path, encoding="utf-8") as fh:
            prof = json.load(fh)
        prof["recipes"] = recipes.recommend(prof)
        text = report.render_quick(prof)
        self.assertIn("Recipe engine pick: vless-reality", text)
        self.assertNotIn("most-transports", text)

    def test_history_filename(self):
        p = profile.build({}, scoring.compute({}), "unknown", {})
        name = profile.history_filename(p)
        self.assertTrue(name.startswith("profile-") and name.endswith(".json"))
        self.assertNotIn(":", name)


class TestWebSteps(unittest.TestCase):
    def _stages(self, dns="ok", tcp="ok", tls="ok", http="ok", status=200, marker=None):
        return {
            "dns": {"outcome": dns},
            "tcp": {"outcome": tcp},
            "tls": {"outcome": tls},
            "http": {"outcome": http, "status": status, "blockpage_marker": marker},
        }

    def test_classify_names_the_failing_stage(self):
        self.assertEqual(web_steps.classify(self._stages()), "reachable")
        self.assertEqual(web_steps.classify(self._stages(dns="error")), "blocked_at_dns")
        self.assertEqual(web_steps.classify(self._stages(tcp="timeout")), "blocked_at_tcp")
        self.assertEqual(web_steps.classify(self._stages(tls="tls_error")), "blocked_at_tls")
        self.assertEqual(web_steps.classify(self._stages(http="error")), "blocked_at_http")
        self.assertEqual(web_steps.classify(self._stages(status=403)), "blocked_at_http")
        self.assertEqual(web_steps.classify(self._stages(status=451)), "blocked_at_http")
        self.assertEqual(
            web_steps.classify(self._stages(status=200, marker="access denied")),
            "blocked_at_http",
        )

    def test_local_cert_store_gap_is_inconclusive_not_blocked(self):
        # Field report 2026-12-24: example.com on Windows failed with
        # "unable to get local issuer certificate" — Python's local
        # trust store, not the firewall. It must not count as blocked.
        stages = self._stages(tls="tls_error")
        stages["tls"].update(
            error="SSLCertVerificationError",
            detail="[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify "
                   "failed: unable to get local issuer certificate")
        self.assertEqual(web_steps.classify(stages),
                         "inconclusive_local_cert")
        # Other certificate failures can be interception: still blocked.
        stages["tls"]["detail"] = "certificate has expired"
        self.assertEqual(web_steps.classify(stages), "blocked_at_tls")

    def test_server_answer_counts_as_reachable(self):
        # A 404/500 is the server answering: the path works.
        self.assertEqual(web_steps.classify(self._stages(status=404)), "reachable")
        self.assertEqual(web_steps.classify(self._stages(status=301)), "reachable")

    def test_ipv6_os_support_is_not_reachability(self):
        # Field report 2026-12-24: OS had IPv6 sockets but the network
        # had no IPv6 service; "available=True" read as "IPv6 works".
        class DeadSock:
            def settimeout(self, _t):
                pass

            def sendto(self, _data, _addr):
                raise OSError("network unreachable")

            def close(self):
                pass

        def dead_connect(_addr, _timeout):
            raise OSError("network unreachable")

        import logging
        result = path_checks.ipv6_check(
            logging.getLogger("test"), sock_factory=DeadSock,
            connect=dead_connect)
        if result["os_support"]:
            self.assertFalse(result["reachable"])
            self.assertFalse(result["udp_dns_ok"])
            self.assertFalse(result["tcp_ok"])

    def test_status_parsing(self):
        self.assertEqual(web_steps._parse_status(b"HTTP/1.1 200 OK\r\n\r\n"), 200)
        self.assertEqual(web_steps._parse_status(b"HTTP/2 403 Forbidden\r\n"), 403)
        self.assertIsNone(web_steps._parse_status(b"not http at all"))
        self.assertIsNone(web_steps._parse_status(b""))

    def test_blockpage_marker_keeps_only_the_name(self):
        self.assertEqual(
            web_steps._blockpage_marker(b"<html>Access Denied by filter</html>"),
            "access denied",
        )
        self.assertIsNone(web_steps._blockpage_marker(b"<html>Hello world</html>"))

    def test_unresolvable_name_stops_at_dns(self):
        # Force the resolver to fail: deterministic in any environment
        # (some sandboxes answer even .invalid names).
        import socket as _socket
        from unittest import mock as _mock

        log = _NullLog()
        with _mock.patch.object(
            web_steps.socket, "getaddrinfo",
            side_effect=_socket.gaierror("Name or service not known"),
        ):
            result = web_steps.check_site("example.com", log)
        self.assertEqual(result["verdict"], "blocked_at_dns")
        self.assertEqual(result["stages"]["dns"]["outcome"], "error")

    def test_closed_port_stops_at_tcp(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
        probe.close()
        log = _NullLog()
        result = web_steps.check_site("127.0.0.1", log, port=free_port)
        self.assertEqual(result["verdict"], "blocked_at_tcp")

    def test_plain_server_stops_at_tls(self):
        # A TCP listener that accepts then closes: TCP ok, TLS handshake
        # gets EOF — the tls_error path, deterministically, offline.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _serve_once():
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                pass
            finally:
                srv.close()

        threading.Thread(target=_serve_once, daemon=True).start()
        log = _NullLog()
        result = web_steps.check_site("127.0.0.1", log, port=port)
        self.assertEqual(result["verdict"], "blocked_at_tls")
        self.assertEqual(result["stages"]["tcp"]["outcome"], "ok")

    def test_local_https_reachable_end_to_end(self):
        # A real TLS server on localhost: proves the tls+http success
        # path (the one this sandbox's proxy makes untestable live).
        server = _LocalHttpsServer()
        if server.skipped:
            self.skipTest("openssl not available")
        try:
            result = web_steps.check_site(
                "localhost", _NullLog(), port=server.port,
                ssl_context=server.client_context(),
            )
            self.assertEqual(result["verdict"], "reachable")
            self.assertEqual(result["stages"]["tls"]["outcome"], "ok")
            self.assertEqual(result["stages"]["http"]["status"], 200)
        finally:
            server.stop()

    def test_local_blockpage_detected(self):
        server = _LocalHttpsServer()
        if server.skipped:
            self.skipTest("openssl not available")
        try:
            result = web_steps.check_site(
                "localhost", _NullLog(), port=server.port, path="/blocked",
                ssl_context=server.client_context(),
            )
            self.assertEqual(result["verdict"], "blocked_at_http")
            self.assertEqual(result["stages"]["http"]["status"], 403)
            self.assertEqual(
                result["stages"]["http"]["blockpage_marker"], "access denied"
            )
        finally:
            server.stop()


class TestControlServer(unittest.TestCase):
    """The server group against the real control-server handler.

    The handler is loaded from the server source (not copied): any drift
    between the two sides breaks these tests on purpose. The file lives
    outside the repo, so the tests skip when it is absent (CI elsewhere).
    """

    HANDLER_PATH = os.path.expanduser("~/workspace/vpn-setup/fwcheck-server.py")

    def _ctx(self, url):
        from types import SimpleNamespace

        return SimpleNamespace(log=_NullLog(), server_url=url)

    def _free_port(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    def test_reachable_end_to_end(self):
        if not os.path.exists(self.HANDLER_PATH):
            self.skipTest("control server source not present")
        srv = _LocalControlServer(self.HANDLER_PATH)
        try:
            result = server.run(self._ctx(srv.url))
        finally:
            srv.stop()
        self.assertTrue(result["reachable"])
        self.assertTrue(result["health_ok"])
        self.assertEqual(result["page_status"], 200)
        self.assertIsNone(result["error"])
        self.assertTrue(result["download"]["complete"])
        self.assertEqual(result["download"]["received_bytes"], server.DOWN_BYTES)
        self.assertEqual(result["upload"]["received_bytes"], server.UP_BYTES)
        # Over plain HTTP there is no handshake to report; the fields
        # are present and None, not a crash.
        self.assertIn("tls_version", result["tls"])
        self.assertIsNone(result["tls"]["tls_version"])

    def test_download_upload_sizes(self):
        if not os.path.exists(self.HANDLER_PATH):
            self.skipTest("control server source not present")
        srv = _LocalControlServer(self.HANDLER_PATH)
        try:
            down = server.download_test(srv.url, _NullLog(), nbytes=12345)
            up = server.upload_test(srv.url, _NullLog(), nbytes=54321)
        finally:
            srv.stop()
        self.assertTrue(down["complete"])
        self.assertEqual(down["received_bytes"], 12345)
        self.assertEqual(up["received_bytes"], 54321)
        self.assertIsNone(up["error"])

    def test_staged_download_completes_on_healthy_server(self):
        if not os.path.exists(self.HANDLER_PATH):
            self.skipTest("control server source not present")
        srv = _LocalControlServer(self.HANDLER_PATH)
        try:
            down = server.download_test(srv.url, _NullLog())
        finally:
            srv.stop()
        self.assertTrue(down["complete"])
        self.assertEqual(down["received_bytes"], server.DOWN_BYTES)
        self.assertFalse(down["stalled"])
        self.assertIsNone(down["stalled_after_bytes"])
        self.assertIsNotNone(down["time_to_first_byte_s"])
        self.assertIsNotNone(down["time_to_headers_s"])
        # Two steps: the 200 KB probe, then the full 2 MB transfer.
        self.assertEqual(len(down["steps"]), 2)
        self.assertEqual(down["steps"][0]["requested_bytes"], server.DOWN_SMALL)
        self.assertTrue(down["steps"][0]["complete"])
        self.assertEqual(down["steps"][1]["requested_bytes"], server.DOWN_BYTES)

    def test_download_stall_after_headers(self):
        # Headers arrive, a few bytes drip out, then nothing for longer
        # than the read timeout: the field failure of 2026-12-07.
        srv = _SlowDripServer(drip_bytes=5000, stall_s=8.0)
        try:
            down = server.download_test(srv.url, _NullLog())
        finally:
            srv.stop()
        self.assertTrue(down["stalled"])
        self.assertEqual(down["stalled_after_bytes"], 5000)
        self.assertEqual(down["received_bytes"], 5000)
        self.assertFalse(down["complete"])
        self.assertEqual(down["error"], "TimeoutError")
        self.assertEqual(down["stalled_stage"], "body")
        self.assertIsNotNone(down["time_to_first_byte_s"])
        self.assertIsNotNone(down["time_to_headers_s"])
        # The small step stalled, so the full step was never attempted.
        self.assertEqual(len(down["steps"]), 1)

    def test_download_zero_bytes_stall(self):
        # Headers arrive, the body never starts at all.
        srv = _SlowDripServer(drip_bytes=0, stall_s=8.0)
        try:
            down = server.download_test(srv.url, _NullLog())
        finally:
            srv.stop()
        self.assertTrue(down["stalled"])
        self.assertEqual(down["stalled_after_bytes"], 0)
        self.assertEqual(down["received_bytes"], 0)
        self.assertIsNone(down["time_to_first_byte_s"])
        self.assertIsNotNone(down["time_to_headers_s"])

    def test_upload_stall_mid_send(self):
        # The server never reads the body: the client's send blocks once
        # the (deliberately tiny) socket buffer fills, and the partial
        # accounting must say exactly how much left the client.
        srv = _NeverReadsServer(stall_s=8.0)
        try:
            up = server.upload_test(srv.url, _NullLog(), nbytes=200_000, sndbuf=8192)
        finally:
            srv.stop()
        self.assertTrue(up["stalled"])
        self.assertEqual(up["stalled_stage"], "send")
        self.assertGreater(up["stalled_after_bytes"], 0)
        self.assertLess(up["stalled_after_bytes"], 200_000)
        self.assertFalse(up["complete"])
        self.assertEqual(up["error"], "TimeoutError")
        self.assertEqual(len(up["steps"]), 1)

    def test_unreachable_server(self):
        url = f"http://127.0.0.1:{self._free_port()}"
        result = server.run(self._ctx(url))
        self.assertFalse(result["reachable"])
        self.assertFalse(result["health_ok"])
        self.assertIsNone(result["page_status"])
        self.assertIsNone(result["download"])
        self.assertIsNone(result["upload"])
        self.assertIsNotNone(result["error"])

    def test_invalid_url_never_touches_network(self):
        result = server.run(self._ctx("not-a-url"))
        self.assertFalse(result["reachable"])
        self.assertEqual(result["error"], "invalid server URL")


class _LocalControlServer:
    """The real control-server handler, served over plain HTTP on localhost."""

    def __init__(self, handler_path):
        import importlib.util
        from http.server import ThreadingHTTPServer

        spec = importlib.util.spec_from_file_location("fwcheck_server", handler_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        class QuietServer(ThreadingHTTPServer):
            # /tls over plain HTTP raises inside the real handler (no
            # .cipher() on a plain socket). That traceback is expected
            # here; silence it so the suite stays readable. The
            # client-side error is what the tests assert.
            def handle_error(self, request, client_address):
                pass

        self._httpd = QuietServer(("127.0.0.1", 0), module.Handler)
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()


class _SlowDripServer:
    """Answers /dl with headers, a few body bytes, then silence.

    Reproduces the 2026-12-07 field failure: the headers arrive, the
    body stalls. ``drip_bytes`` is how much body arrives before the
    stall; ``stall_s`` must exceed the client's read timeout (5 s).
    """

    def __init__(self, drip_bytes=0, stall_s=8.0):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from urllib.parse import parse_qs, urlparse

        drip = drip_bytes
        stall = stall_s

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                n = int(parse_qs(urlparse(self.path).query).get("bytes", ["0"])[0])
                first = b"x" * min(drip, n)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(n))
                self.end_headers()
                try:
                    if first:
                        self.wfile.write(first)
                        self.wfile.flush()
                    time.sleep(stall)
                    self.wfile.write(b"x" * (n - len(first)))
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args):
                pass

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()


class _NeverReadsServer:
    """Accepts POSTs and never reads the request body, then stalls.

    The client's send blocks once the socket buffer fills — the upload
    equivalent of the download drip.
    """

    def __init__(self, stall_s=8.0):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        stall = stall_s

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                time.sleep(stall)
                try:
                    body = b'{"received": 0}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args):
                pass

        class SmallBufferServer(ThreadingHTTPServer):
            # Shrink the receive buffer on the listening socket: Linux
            # inherits it into accepted sockets, so the client's send
            # cannot disappear into a large kernel buffer — with a
            # small client send buffer too, a 50 KB send must block.
            def server_bind(self):
                import socket as _socket

                self.socket.setsockopt(_socket.SOL_SOCKET, _socket.SO_RCVBUF, 8192)
                super().server_bind()

        self._httpd = SmallBufferServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()


class _LocalHttpsServer:
    """A tiny TLS server on 127.0.0.1 with a fresh local CA (openssl)."""

    def __init__(self):
        import shutil
        import ssl as _ssl
        import subprocess
        import tempfile
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        self.skipped = shutil.which("openssl") is None
        self._tmp = None
        self._httpd = None
        if self.skipped:
            return
        self._tmp = tempfile.mkdtemp(prefix="fwcheck-test-ca-")
        d = self._tmp
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.crt",
             "-days", "1", "-subj", "/CN=fwcheck-test-ca"],
            check=True, capture_output=True)
        subprocess.run(
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-keyout", f"{d}/srv.key", "-out", f"{d}/srv.csr",
             "-subj", "/CN=localhost"],
            check=True, capture_output=True)
        with open(f"{d}/san.cnf", "w") as fh:
            fh.write("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
        subprocess.run(
            ["openssl", "x509", "-req", "-in", f"{d}/srv.csr",
             "-CA", f"{d}/ca.crt", "-CAkey", f"{d}/ca.key",
             "-CAcreateserial", "-out", f"{d}/srv.crt", "-days", "1",
             "-extfile", f"{d}/san.cnf"],
            check=True, capture_output=True)

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/blocked":
                    body = b"<html>Access Denied</html>"
                    self.send_response(403)
                else:
                    body = b"hello"
                    self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        srv_ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(f"{d}/srv.crt", f"{d}/srv.key")
        self._httpd.socket = srv_ctx.wrap_socket(self._httpd.socket, server_side=True)
        self.port = self._httpd.socket.getsockname()[1]
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def client_context(self):
        import ssl as _ssl

        ctx = _ssl.create_default_context(cafile=f"{self._tmp}/ca.crt")
        return ctx

    def stop(self):
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()


class _NullLog:
    def info(self, *args, **kwargs):
        pass

    def error(self, *args, **kwargs):
        pass


class TestReportServerStall(unittest.TestCase):
    """The report line names the stall point, not a bare timeout."""

    def test_stall_line(self):
        # The numbers are the real v0.6.0 field run of 2026-12-07.
        profile = {
            "mode": "normal-filtered",
            "scores": {"dns_health": 15, "tls_freedom": 52,
                       "udp_liveness": 100, "real_throughput": 100},
            "results": {"server": {
                "reachable": True, "health_ok": True, "page_status": 200,
                "download": {"complete": False, "stalled": True,
                             "stalled_after_bytes": 0, "stalled_stage": "body",
                             "time_to_first_byte_s": None,
                             "received_bytes": 0, "mbps": 0.0,
                             "error": "TimeoutError"},
                "upload": {"complete": False, "stalled": True,
                           "stalled_after_bytes": 0, "stalled_stage": "send",
                           "time_to_first_byte_s": None,
                           "sent_bytes": 0, "mbps": None,
                           "error": "TimeoutError"},
                "tls": {"tls_version": "TLSv1.3",
                        "cipher": "TLS_AES_256_GCM_SHA384"},
                "error": None}},
            "recipes": None,
        }
        text = report.render(profile)
        self.assertIn("download stalled after 0 B", text)
        self.assertIn("no body byte arrived", text)
        self.assertIn("upload stalled after 0 B", text)


class TestI18nAndProfile(unittest.TestCase):
    def test_en_loads_and_unknown_lang_falls_back(self):
        en = i18n.load("en")
        self.assertIn("main_1", en)
        self.assertIs(i18n.load("xx"), en)

    def test_missing_groups_are_none(self):
        scores = scoring.compute({})
        self.assertIsNone(scores["dns_health"])
        self.assertIsNone(scores["tls_freedom"])

    def test_profile_shape(self):
        p = profile.build({}, scoring.compute({}), "unknown", {"admin": False})
        self.assertEqual(p["schema"], 1)
        self.assertIn("scores", p)
        self.assertNotIn("public_ip", str(p).lower())


if __name__ == "__main__":
    unittest.main()

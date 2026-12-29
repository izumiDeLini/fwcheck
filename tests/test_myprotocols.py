"""v0.10.1: My protocols deep test of the user's own endpoints."""

import base64
import json
import unittest
from unittest import mock

from fwcheck import config, menu, myprotocols
from fwcheck.diaglog import DiagLog

SECRET = "11111111-2222-3333-4444-555555555555"


class TestParse(unittest.TestCase):
    def test_vless_link_sanitized(self):
        e = myprotocols.parse_entry(
            f"vless://{SECRET}@example.com:30131?type=grpc"
            "&security=reality&sni=www.amazon.com#my-grpc")
        self.assertEqual(e["protocol"], "grpc")
        self.assertEqual((e["host"], e["port"]), ("example.com", 30131))
        self.assertEqual(e["sni"], "www.amazon.com")
        self.assertTrue(e["tls_expected"])
        self.assertNotIn(SECRET, json.dumps(e))

    def test_hostport_refused(self):
        # Link-only (2026-12-24): a typed host:port carries no SNI,
        # so its TLS probe fails for no real reason.
        for raw in ("grpc example.com:30131", "example.com:30131+grpc",
                    "example.com:30131/grpc", "example.com:30132+ss"):
            self.assertIsNone(myprotocols.parse_entry(raw))

    def test_amneziawg_vpn_link(self):
        conf = ("# AmneziaWG\n[Interface]\nPrivateKey = SECRETKEY\n"
                "[Peer]\nPublicKey = PEERKEY\n"
                "Endpoint = example.com:30133\n")
        link = "vpn://" + base64.urlsafe_b64encode(
            conf.encode()).decode()
        e = myprotocols.parse_entry(link)
        self.assertEqual(e["protocol"], "amneziawg")
        self.assertEqual((e["host"], e["port"]), ("example.com", 30133))
        self.assertEqual(e["transport"], "udp")
        self.assertNotIn("SECRETKEY", json.dumps(e))
        self.assertNotIn("PEERKEY", json.dumps(e))
        # Throne exports the same conf as wg://
        e2 = myprotocols.parse_entry("wg://" + link.split("://", 1)[1])
        self.assertEqual((e2["protocol"], e2["port"]),
                         ("amneziawg", 30133))

    def test_hysteria2_udp(self):
        e = myprotocols.parse_entry("hysteria2://pw@example.com:443#hy2")
        self.assertEqual(e["transport"], "udp")
        self.assertNotIn("pw@", json.dumps(e))

    def test_vmess_link(self):
        obj = {"add": "example.com", "port": "8443", "net": "ws",
               "tls": "tls", "sni": "cdn.example.com", "ps": "vm",
               "id": SECRET}
        link = "vmess://" + base64.b64encode(
            json.dumps(obj).encode()).decode()
        e = myprotocols.parse_entry(link)
        self.assertEqual((e["protocol"], e["port"]), ("ws", 8443))
        self.assertNotIn(SECRET, json.dumps(e))

    def test_wg_host_form_amnezia(self):
        # Throne: wg://host:port?private_key=...&enable_amnezia=true
        e = myprotocols.parse_entry(
            "wg://example.com:30133?private_key=SECRETKEY"
            "&enable_amnezia=true&jc=5#AmneziaWG")
        self.assertEqual(e["protocol"], "amneziawg")
        self.assertEqual((e["host"], e["port"]), ("example.com", 30133))
        self.assertNotIn("SECRETKEY", json.dumps(e))

    def test_commas_inside_link_params(self):
        link = ("vless://u@example.com:30130?type=xhttp"
                "&security=reality&sni=www.amazon.com"
                "&xmux=%7B%22maxConcurrency%22:%2216-32%22,"
                "%22maxConnections%22:%220%22%7D#xhttp")
        entries, invalid = myprotocols.parse_entries(
            link + ", ss://pw@example.com:30132#ss")
        self.assertEqual(len(entries), 2)
        self.assertEqual(invalid, [])
        self.assertEqual(entries[0]["protocol"], "xhttp")

    def test_control_url(self):
        e = myprotocols.parse_entry("https://example.com:8443")
        self.assertEqual(e["protocol"], "control")
        self.assertEqual(e["control_url"], "https://example.com:8443")

    def test_invalid(self):
        entries, invalid = myprotocols.parse_entries(
            "nonsense, foo://bar, vless://u@example.com:30131?type=grpc&security=reality&sni=www.amazon.com")
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(invalid), 2)


def fake_evidence(**over):
    ev = {"dns_ip": "1.2.3.4", "dns_error": None,
          "samples": {"sent": 5, "ok": 5, "loss_pct": 0,
                      "rtt_median_ms": 40, "jitter_ms": 2, "errors": []},
          "upload": {"requested_bytes": myprotocols.UPLOAD_BYTES,
                     "sent_bytes": myprotocols.UPLOAD_BYTES,
                     "complete": True, "mbps": 20}}
    ev.update(over)
    return ev


class TestScoring(unittest.TestCase):
    def test_upload_at_least_12mb(self):
        self.assertGreaterEqual(myprotocols.UPLOAD_BYTES, 12 * 1024 * 1024)

    def test_tls_cap_75(self):
        entry = myprotocols.parse_entry("vless://u@example.com:30131?type=grpc&security=reality&sni=www.amazon.com")
        ev = fake_evidence(staged={"steps": [
            {"step": "tls_handshake", "ok": True}], "died_at": None})
        score, cap, why, sub, status, reason = \
            myprotocols.score_entry(entry, ev)
        self.assertEqual(cap, 75)
        self.assertLessEqual(score, 75)
        self.assertEqual(status, "works")
        self.assertIn("12.0/12 MB", reason)

    def test_blocked_tcp(self):
        entry = myprotocols.parse_entry("vless://u@example.com:30131?type=grpc&security=reality&sni=www.amazon.com")
        ev = fake_evidence(samples={"sent": 5, "ok": 0, "loss_pct": 100,
                                    "rtt_median_ms": None,
                                    "jitter_ms": None,
                                    "errors": ["timeout"] * 5})
        score, cap, why, sub, status, reason = \
            myprotocols.score_entry(entry, ev)
        self.assertEqual(status, "blocked")
        self.assertLessEqual(score, 10)

    def test_udp_silence_inconclusive_cap(self):
        entry = myprotocols.parse_entry("hysteria2://pw@example.com:443")
        ev = fake_evidence(samples={"sent": 5, "ok": 0, "replies": 0,
                                    "loss_pct": 100, "rtt_median_ms": None,
                                    "jitter_ms": None, "errors": [],
                                    "silence_inconclusive": True})
        score, cap, why, sub, status, reason = \
            myprotocols.score_entry(entry, ev)
        self.assertEqual(cap, 30)
        self.assertIn("inconclusive", why + reason)

    def test_packet_limit_punished(self):
        entry = myprotocols.parse_entry("vless://u@example.com:30131?type=grpc&security=reality&sni=www.amazon.com")
        ev = fake_evidence(staged={
            "steps": [{"step": "tls_handshake", "ok": True}],
            "died_at": "app_write_3", "error": "reset",
            "steps_completed": 5, "suspected_packet_limit": True})
        score, *_rest, status, reason = myprotocols.score_entry(entry, ev)
        self.assertLessEqual(score, 25)
        self.assertIn("packet-count", reason)


class TestRunMocked(unittest.TestCase):
    def test_probe_entry_expert_fields_no_secret(self):
        entry = myprotocols.parse_entry(
            f"vless://{SECRET}@example.com:30131?type=grpc"
            "&security=reality&sni=www.amazon.com")
        with mock.patch.object(myprotocols, "_resolve",
                               return_value=("1.2.3.4", None)), \
             mock.patch.object(myprotocols, "tcp_samples",
                               return_value=fake_evidence()["samples"]), \
             mock.patch.object(myprotocols, "tls_staged", return_value={
                 "steps": [{"step": "tls_handshake", "ok": True}],
                 "died_at": None, "steps_completed": 14}), \
             mock.patch.object(myprotocols, "sustained_upload_tcp",
                               return_value=fake_evidence()["upload"]), \
             mock.patch.object(myprotocols, "opportunistic_download",
                               return_value={"received_bytes": 0}):
            result = myprotocols.run([entry], DiagLog(None))
        row = result["results"][0]
        for key in ("status", "score", "cap", "cap_reason", "reason",
                    "sub_scores", "evidence"):
            self.assertIn(key, row)
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertIn("My protocols", myprotocols.render(result))

    def test_config_roundtrip_sanitized(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            entries = [{"protocol": "grpc", "host": "example.com",
                        "port": 30131, "sni": "www.amazon.com"}]
            config.set_my_protocols(entries, td)
            self.assertEqual(config.my_protocols(td), entries)

    def test_menu_and_cli_wired(self):
        from fwcheck.i18n import text
        self.assertIn("My protocols", text("en", "personal_3"))
        self.assertIn("Last results", text("en", "personal_6"))
        # CLI with no saved entries: clean error, no traceback.
        import tempfile
        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(menu, "STATE_DIR", td):
            self.assertEqual(menu.main(["--my-protocols"]), 2)


if __name__ == "__main__":
    unittest.main()


class TestFieldRun20261227(unittest.TestCase):
    """IPv6 links and UDP silence (field run 2026-12-27)."""

    def test_ip_literals_need_no_dns(self):
        self.assertEqual(myprotocols._resolve("2001:db8::1"),
                         ("2001:db8::1", None))
        self.assertEqual(myprotocols._resolve("192.0.2.7"),
                         ("192.0.2.7", None))

    def test_family(self):
        import socket
        self.assertEqual(myprotocols._family("2001:db8::1"), socket.AF_INET6)
        self.assertEqual(myprotocols._family("192.0.2.7"), socket.AF_INET)

    def test_ipv6_tcp_connect_localhost(self):
        import socket
        if not socket.has_ipv6:
            self.skipTest("no IPv6 in this Python")
        try:
            srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            srv.bind(("::1", 0))
        except OSError:
            self.skipTest("::1 not available")
        srv.listen(8)
        port = srv.getsockname()[1]
        try:
            res = myprotocols.tcp_samples("::1", port, count=2, timeout=2)
        finally:
            srv.close()
        self.assertEqual(res.get("ok"), 2, res)

    def test_udp_silence_is_inconclusive_not_blocked(self):
        entry = myprotocols.parse_entry("hysteria2://pw@example.com:443")
        ev = fake_evidence(samples={"sent": 5, "ok": 0, "replies": 0,
                                    "loss_pct": 100, "rtt_median_ms": None,
                                    "jitter_ms": None, "errors": [],
                                    "silence_inconclusive": True})
        *_rest, status, reason = myprotocols.score_entry(entry, ev)
        self.assertEqual(status, "inconclusive")


class TestNoRoute(unittest.TestCase):
    """Provider without IPv6: say so, never call it blocked."""

    def test_no_route_is_not_measured(self):
        entry = myprotocols.parse_entry(
            "vless://u@[2001:db8::1]:443?security=reality&sni=www.amazon.com")
        score, cap, why, sub, status, reason = myprotocols.score_entry(
            entry, {"dns_ip": "2001:db8::1", "dns_error": None,
                    "no_route": "ipv6"})
        self.assertEqual(status, "not measured")
        self.assertIn("no IPv6 route", reason)
        self.assertIn("not a block", reason)

    def test_probe_entry_skips_probes_without_route(self):
        from unittest import mock
        entry = myprotocols.parse_entry(
            "vless://u@[2001:db8::1]:443?security=reality&sni=www.amazon.com")
        with mock.patch.object(myprotocols, "_has_route", return_value=False), \
                mock.patch.object(myprotocols, "tcp_samples") as tcp:
            ev = myprotocols.probe_entry(entry, log=mock.Mock())
        tcp.assert_not_called()
        self.assertEqual(ev["evidence"].get("no_route"), "ipv6")
        self.assertEqual(ev["status"], "not measured")
        self.assertIn("not measured", myprotocols.render({"results": [ev]}))


class TestServerHint(unittest.TestCase):
    def _row(self, protocol):
        return {"protocol": protocol, "host": "example.com", "port": 443,
                "transport": "tcp", "name": None, "status": "partial",
                "score": 50, "cap": 75, "reason": "r", "cap_reason": "c",
                "sub_scores": {}, "evidence": {}}

    def test_hint_without_control_entry(self):
        out = myprotocols.render({"results": [self._row("vless")]})
        self.assertIn("control-server", out)

    def test_no_hint_with_control_entry(self):
        out = myprotocols.render({"results": [self._row("control"),
                                              self._row("vless")]})
        self.assertNotIn("Tip:", out)

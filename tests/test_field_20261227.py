"""Regressions from the real test from Iran on 2026-12-27."""
import http.server
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from fwcheck import report
from fwcheck.tests import perf, tls_sni


class _Log:
    def info(self, *_a, **_k):
        pass


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


def _serve(handler):
    srv = _Server(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class FreezeHandler(http.server.BaseHTTPRequestHandler):
    """Sends 60 KB at once, then goes silent (the field signature)."""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "500000")
        self.end_headers()
        self.wfile.write(b"x" * 60_000)
        self.wfile.flush()
        time.sleep(3)

    def log_message(self, *a):
        pass


class SlowSinkHandler(http.server.BaseHTTPRequestHandler):
    """Reads a little of the body, then stalls without answering."""

    def do_POST(self):
        self.rfile.read(32_768)
        time.sleep(3)

    def log_message(self, *a):
        pass


class TestPerfFreeze(unittest.TestCase):
    def test_tail_gap_counted_and_freeze_reported(self):
        srv = _serve(FreezeHandler)
        url = f"http://127.0.0.1:{srv.server_address[1]}/?n={{n}}"
        try:
            with mock.patch.object(perf, "DOWN_URL", url), \
                    mock.patch.object(perf, "FREEZE_MIN_GAP_S", 0.5):
                res = perf.download_test(_Log(), nbytes=500_000)
        finally:
            srv.shutdown()
        self.assertFalse(res["complete"])
        self.assertEqual(res["received_bytes"], 60_000)
        self.assertGreaterEqual(res["max_gap_s"], 0.5)
        self.assertEqual(res["freeze_after_bytes"], 60_000)

    def test_freeze_rules(self):
        self.assertEqual(perf.freeze_after(62_000, False, 10.0, [62_000]),
                         62_000)
        self.assertIsNone(perf.freeze_after(500_000, True, 0, [500_000]))
        self.assertIsNone(perf.freeze_after(0, False, 10, []))
        # slow drip over many seconds is slowness, not a freeze
        self.assertIsNone(perf.freeze_after(60_000, False, 6,
                                            [10_000] * 6))
        self.assertIsNone(perf.freeze_after(400_000, False, 10, [400_000]))


class TestPartialUpload(unittest.TestCase):
    def test_partial_bytes_reported(self):
        srv = _serve(SlowSinkHandler)
        url = f"http://127.0.0.1:{srv.server_address[1]}/up"
        try:
            with mock.patch.object(perf, "UP_URL", url):
                res = perf.upload_test(_Log(), nbytes=8_000_000)
        finally:
            srv.shutdown()
        self.assertIsNotNone(res["error"])
        self.assertGreater(res["sent_bytes"], 0)
        self.assertLess(res["sent_bytes"], 8_000_000)

    def test_counting_body(self):
        body = perf._CountingBody(b"a" * 100, blocksize=30)
        while body.read(30):
            pass
        self.assertEqual(body.sent, 100)


class TestQuickReportFreezeLine(unittest.TestCase):
    def test_line_shown(self):
        prof = {"results": {"perf": {"download": {
            "freeze_after_bytes": 62_000}}}}
        self.assertIn("froze after 61 KB", report.render_quick(prof))

    def test_no_line_without_freeze(self):
        prof = {"results": {"perf": {"download": {"complete": True}}}}
        self.assertNotIn("froze", report.render_quick(prof))


class TestTlsQuickBothAllowed(unittest.TestCase):
    def test_second_allowed_name_rescues_control(self):
        def fake(ip, sni, log):
            return {"outcome": "reset" if sni != "www.cloudflare.com"
                    else "ok"}

        class Ctx:
            quick = True
            log = _Log()

        with mock.patch.object(tls_sni, "probe_sni", fake):
            res = tls_sni.run(Ctx())
        self.assertTrue(res["summary"]["allowed_ok"])


if __name__ == "__main__":
    unittest.main()


class TestMyProtocolsOwnFile(unittest.TestCase):
    def test_results_saved_to_own_file(self):
        import json
        from fwcheck import menu, myprotocols
        with tempfile.TemporaryDirectory() as d:
            own = os.path.join(d, "my-protocols.json")
            fake = {"results": [], "entries": []}
            entry = myprotocols.parse_entry(
                "vless://u@example.com:443?security=reality&sni=a.b")
            with mock.patch.object(menu, "STATE_DIR", d), \
                    mock.patch.object(menu, "LAST_PROFILE",
                                      os.path.join(d, "last-profile.json")), \
                    mock.patch.object(menu, "MY_PROTOCOLS_FILE", own), \
                    mock.patch.object(myprotocols, "run", return_value=fake), \
                    mock.patch("builtins.print"):
                menu._my_protocols_check(entries=[entry])
            with open(own) as fh:
                self.assertEqual(json.load(fh), fake)


class TestVersionFlag(unittest.TestCase):
    def test_version_flag(self):
        import subprocess, sys
        import fwcheck
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        out = subprocess.run([sys.executable, "fwcheck.py", "--version"],
                             cwd=root, capture_output=True, text=True,
                             timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), f"fwcheck {fwcheck.__version__}")

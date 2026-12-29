"""Commercial mode removed (v0.9.3, the maintainer's decision 2026-12-14).

Field verdict: a browser cannot probe raw VPN ports or measure the
best protocol, so the seller/customer-link flow only proved
reachability — not worth its complexity. The main menu is now
Personal / Server / Settings, and the control server keeps only the
measurement endpoints personal scans use (/health, /, /dl, /up,
/tls); customer/seller routes answer 404.
"""

import http.client
import importlib.util
import io
import json
import os
import sys
import threading
import unittest
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fwcheck import menu  # noqa: E402
from fwcheck.i18n import text  # noqa: E402


def _load_server():
    path = os.path.join(os.path.dirname(__file__), "..",
                        "server", "fwcheck-server.py")
    spec = importlib.util.spec_from_file_location("fwcheck_server", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MenuTest(unittest.TestCase):
    def test_main_menu_has_no_commercial(self):
        self.assertEqual(text("en", "main_1"),
                         "Personal — scans for yourself")
        self.assertIn("Server", text("en", "main_2"))
        self.assertEqual(text("en", "main_3"), "Settings")
        answers = iter(["0"])
        out = io.StringIO()
        with mock.patch("builtins.input", lambda prompt="": next(answers)), \
                redirect_stdout(out):
            self.assertEqual(menu.menu(), 0)
        shown = out.getvalue()
        self.assertNotIn("Commercial", shown)
        self.assertIn("3) Settings", shown)
        self.assertNotIn("4)", shown.split("Main menu")[1])


class ServerRoutesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server_mod = _load_server()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0),
                                        cls.server_mod.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request(method, path, body=body)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data

    def test_health_still_ok(self):
        status, data = self._request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["status"], "ok")

    def test_download_still_works(self):
        status, data = self._request("GET", "/dl?bytes=1024")
        self.assertEqual(status, 200)
        self.assertEqual(len(data), 1024)

    def test_customer_and_seller_routes_404(self):
        for method, path, body in (
                ("GET", "/c/sometoken", None),
                ("POST", "/c/sometoken/result", b"{}"),
                ("GET", "/seller/results", None)):
            status, _ = self._request(method, path, body)
            self.assertEqual(status, 404, f"{method} {path}")


if __name__ == "__main__":
    unittest.main()

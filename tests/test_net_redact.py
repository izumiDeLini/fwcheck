import os
import tempfile
import unittest
from unittest import mock

from fwcheck import diaglog, net
from fwcheck.diaglog import DiagLog, redact


class TestDirectOpener(unittest.TestCase):
    def test_env_proxy_is_ignored(self):
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9",
                                          "HTTPS_PROXY": "http://127.0.0.1:9"}):
            # An empty ProxyHandler registers no *_open methods, so no
            # handler in the opener may carry a proxy.
            for h in net._DIRECT_OPENER.handlers:
                self.assertFalse(getattr(h, "proxies", None))
            self.assertTrue(net.env_proxy_present())


class TestRedact(unittest.TestCase):
    def test_masks_private_and_public_ips(self):
        out = redact("resolver 192.168.1.20 public 5.160.12.34 ok")
        self.assertIn("192.168.x.x", out)
        self.assertIn("5.160.x.x", out)
        self.assertNotIn("12.34", out)

    def test_keeps_well_known_resolvers_and_versions(self):
        out = redact("doh via 1.1.1.1 and 8.8.8.8, fwcheck 0.10.3")
        self.assertIn("1.1.1.1", out)
        self.assertIn("8.8.8.8", out)
        self.assertIn("0.10.3", out)

    def test_masks_ipv6_but_not_times(self):
        out = redact("v6 2a01:5ec0:1000:2::34 at 12:34:56")
        self.assertIn("2a01:5ec0:x:x:x:x:x:x", out)
        self.assertIn("12:34:56", out)

    def test_masks_link_credentials_and_uuids(self):
        link = "vless://0f8e2c1a-1b2c-4d5e-8f90-123456789abc@srv.example:443?sni=a.b"
        out = redact(link)
        self.assertNotIn("0f8e2c1a", out)
        self.assertTrue(out.startswith("vless://***@srv.example:443"))
        self.assertIn("********-****", redact("id 0f8e2c1a-1b2c-4d5e-8f90-123456789abc"))

    def test_log_file_redacted_only_when_enabled(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "run.log")
            try:
                diaglog.set_redact(True)
                log = DiagLog(p)
                log.info("public ip 5.160.12.34")
                log.close()
            finally:
                diaglog.set_redact(False)
            log = DiagLog(p)
            log.info("public ip 5.160.12.35")
            log.close()
            with open(p, encoding="utf-8") as fh:
                body = fh.read()
            self.assertIn("5.160.x.x", body)
            self.assertNotIn("5.160.12.34", body)
            self.assertIn("5.160.12.35", body)


if __name__ == "__main__":
    unittest.main()

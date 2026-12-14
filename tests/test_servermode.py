"""Server mode (phase 4): parsers, bind/egress, verdict honesty."""

import errno
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fwcheck import servermode
from fwcheck.i18n import text


class FakeLog:
    def info(self, *a):
        pass

    def error(self, *a):
        pass


TCP_SAMPLE = """  sl  local_address rem_address   st tx_queue rx_queue
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000
   1: 0100007F:2053 00000000:0000 0A 00000000:00000000
   2: 0A00020F:C350 01010101:01BB 01 00000000:00000000
"""
UDP_SAMPLE = """  sl  local_address rem_address   st tx_queue rx_queue
   0: 00000000:0035 00000000:0000 07 00000000:00000000
   1: 0A00020F:D431 01010101:0035 01 00000000:00000000
"""


class TestParsers(unittest.TestCase):
    def test_tcp_listen_only(self):
        self.assertEqual(servermode.parse_proc_net(TCP_SAMPLE, "tcp"),
                         [443, 8275])

    def test_udp_bound_only(self):
        self.assertEqual(servermode.parse_proc_net(UDP_SAMPLE, "udp"), [53])

    def test_listening_ports_synthetic(self):
        data = {"tcp": TCP_SAMPLE, "udp": UDP_SAMPLE,
                "tcp6": None, "udp6": None}
        out = servermode.listening_ports(read_file=data.get)
        self.assertEqual(out["tcp"], [443, 8275])
        self.assertEqual(out["udp"], [53])

    def test_network_hints(self):
        files = {
            "/proc/net/route": "Iface Destination Gateway\n"
                               "eth0 00000000 0101A8C0 0003\n",
            "/etc/resolv.conf": "nameserver 1.1.1.1\nnameserver 8.8.8.8\n",
        }
        hints = servermode.network_hints(read_file=files.get)
        self.assertEqual(hints["default_route"], "eth0")
        self.assertEqual(hints["nameservers"], ["1.1.1.1", "8.8.8.8"])


class FakeSock:
    def __init__(self, err=None):
        self.err = err

    def bind(self, addr):
        if self.err:
            raise OSError(self.err, "boom")

    def close(self):
        pass


class TestBindEgress(unittest.TestCase):
    def test_bind_free_inuse_denied(self):
        seq = iter([None, errno.EADDRINUSE, errno.EACCES])
        out = servermode.bind_test(
            [443, 8443, 30130], "tcp",
            sock_factory=lambda proto: FakeSock(next(seq)))
        self.assertEqual(out, {"443": "free", "8443": "in_use",
                               "30130": "denied"})

    def test_egress_ok_and_fail(self):
        def connect(target, timeout):
            if target[1] == 80:
                raise OSError("refused")
        out = servermode.egress_tcp(FakeLog(), connect=connect,
                                    clock=iter([0, 0.01, 0, 0, 0.02]).__next__)
        self.assertTrue(out["1.1.1.1:443"]["ok"])
        self.assertFalse(out["1.1.1.1:80"]["ok"])


class TestVerdict(unittest.TestCase):
    def _result(self, **kw):
        base = {"egress_tcp": {"1.1.1.1:443": {"ok": True}},
                "bind_tcp": {"443": "free"}, "bind_udp": {"443": "free"},
                "dns": {"clean": True}, "stability": {"received": 40}}
        base.update(kw)
        return base

    def test_healthy_server(self):
        lines = servermode.verdict(self._result())
        self.assertIn("REALITY / TCP protocols: yes", lines[0])
        self.assertIn("UDP protocols", lines[1])
        self.assertIn(": yes", lines[1])
        self.assertIn("NOT measured", lines[-1])

    def test_no_egress_no_reality(self):
        lines = servermode.verdict(self._result(
            egress_tcp={"1.1.1.1:443": {"ok": False}}))
        self.assertIn(": no", lines[0])

    def test_no_udp_replies_no_udp(self):
        lines = servermode.verdict(self._result(stability={"received": 0}))
        self.assertIn(": no", lines[1])

    def test_render_has_honesty_line(self):
        result = self._result()
        result["verdict"] = servermode.verdict(result)
        rendered = servermode.render(result)
        self.assertIn("bindable is not reachable", rendered)
        self.assertIn("This server can serve:", rendered)


class TestMenuStrings(unittest.TestCase):
    def test_server_menu_and_manual_example(self):
        self.assertIn("Server", text("en", "main_2"))
        self.assertEqual(text("en", "main_3"), "Settings")
        self.assertIn("google.com", text("en", "manual_example"))


if __name__ == "__main__":
    unittest.main()

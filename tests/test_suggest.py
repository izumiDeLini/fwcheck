"""--suggest: copy-pastable settings from a saved profile, no secrets."""

import contextlib
import io
import json
import os
import tempfile
import unittest

from fwcheck import menu, suggest

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, "..", "examples", "sample-profile.json")


def _write(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def _profile():
    return {
        "created_at": "2026-12-27T10:00:00+01:00", "tier": "quick",
        "tool": {"version": "0.10.3"}, "mode": "filtered",
        "methods": [
            {"id": "vless-reality-grpc", "label": "VLESS + REALITY (gRPC)",
             "status": "works", "score": 90, "core": "xray"},
            {"id": "vless-reality-xhttp", "label": "VLESS + REALITY (XHTTP)",
             "status": "works", "score": 90, "core": "xray"},
            {"id": "shadowsocks", "label": "Shadowsocks 2022",
             "status": "partial", "score": 55, "core": "both"},
            {"id": "hysteria2", "label": "Hysteria2",
             "status": "blocked", "score": 0, "core": "sing-box"},
            {"id": "ikev2", "label": "IKEv2", "status": "not measured",
             "score": None, "core": "sing-box"},
        ],
        "core": {"core": "xray", "reason": "your top methods need Xray"},
        "recipes": {
            "recommendations": [{
                "id": "vless-reality", "priority": 1,
                "confidence": "measured",
                "reasons": ["SNI filtering measured"],
                "params": {"camouflage_sni_candidates": ["www.example.com",
                                                         "cdn.example.net"],
                           "transports": ["grpc", "xhttp", "tcp"]},
                "notes": []}],
            "advisories": ["Packet loss measured on the probe path"]},
        "my_protocols": {"results": [
            {"protocol": "grpc", "host": "203.0.113.7", "port": 30131,
             "sni": "www.example.com", "name": "my server",
             "status": "works", "score": 80}]},
    }


class TestSuggest(unittest.TestCase):
    def test_top_methods_core_and_recipe_params(self):
        out = suggest.render(_profile())
        self.assertIn("method.1 = vless-reality-grpc", out)
        self.assertIn("method.3 = shadowsocks", out)
        self.assertNotIn("method.4", out)
        self.assertIn("core = xray", out)
        self.assertIn("recipe.1 = vless-reality  # measured", out)
        self.assertIn("recipe.1.camouflage_sni_candidates = www.example.com, "
                      "cdn.example.net", out)
        self.assertIn("recipe.1.transports = grpc, xhttp, tcp", out)
        self.assertIn("# advisory: Packet loss", out)
        self.assertIn("own.best_protocol = grpc", out)

    def test_no_server_details_from_my_protocols(self):
        out = suggest.render(_profile())
        self.assertNotIn("203.0.113.7", out)
        self.assertNotIn("30131", out)
        self.assertNotIn("my server", out)

    def test_poor_network_warns(self):
        prof = _profile()
        for row in prof["methods"]:
            if row["score"]:
                row["score"] = 30
        self.assertIn("below 40", suggest.render(prof))

    def test_old_profile_recomputed(self):
        with open(SAMPLE, encoding="utf-8") as fh:
            prof = json.load(fh)
        out = suggest.render(prof)
        self.assertIn("recomputed", out)
        self.assertIn("method.1 =", out)
        self.assertIn("recipe.1 = dns-tunnel", out)

    def test_empty_profile_says_nothing_measured(self):
        out = suggest.render({"created_at": "x"})
        self.assertIn("No method could be scored", out)
        self.assertNotIn("method.1", out)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "p.json")
            _write(path, _profile())
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = menu.main(["--suggest", path])
            self.assertEqual(code, 0)
            self.assertIn("method.1 = vless-reality-grpc", buf.getvalue())
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = menu.main(["--suggest", os.path.join(td, "none.json")])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()

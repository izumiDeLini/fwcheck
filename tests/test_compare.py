"""--compare: concise diff of two saved profiles."""

import contextlib
import copy
import io
import json
import os
import tempfile
import unittest

from fwcheck import compare, menu

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, "..", "examples", "sample-profile.json")


def _write(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def _write_text(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)


def _profile(**over):
    prof = {
        "schema": 1, "tool": {"name": "fwcheck", "version": "0.10.3"},
        "created_at": "2026-12-27T10:00:00+01:00", "tier": "quick",
        "mode": "filtered",
        "scores": {"dns_health": 50, "tls_freedom": 60, "udp_liveness": 0,
                   "real_throughput": 80},
        "methods": [
            {"id": "vless-reality-grpc", "label": "VLESS + REALITY (gRPC)",
             "status": "works", "score": 90},
            {"id": "shadowsocks", "label": "Shadowsocks 2022",
             "status": "partial", "score": 55},
            {"id": "hysteria2", "label": "Hysteria2",
             "status": "blocked", "score": 0},
        ],
        "core": {"core": "xray", "line": "Best core for you: Xray"},
    }
    prof.update(over)
    return prof


class TestDiff(unittest.TestCase):
    def test_identical_profiles_report_no_changes(self):
        diff = compare.diff_profiles(_profile(), _profile())
        self.assertFalse(compare.has_changes(diff))
        self.assertIn("No changes", compare.render_diff(diff))

    def test_scores_mode_and_methods(self):
        new = _profile(mode="throttled",
                       created_at="2026-12-27T11:00:00+01:00")
        new["scores"]["udp_liveness"] = 50
        new["scores"]["tls_freedom"] = 40
        new["methods"][0].update(status="partial", score=60)
        new["methods"][2].update(status="works", score=70)
        diff = compare.diff_profiles(_profile(), new)
        self.assertEqual(diff["mode"], ["filtered", "throttled"])
        self.assertIn(["udp_liveness", 0, 50], diff["scores"])
        self.assertIn(["tls_freedom", 60, 40], diff["scores"])
        self.assertEqual(diff["now_working"], ["Hysteria2"])
        self.assertEqual(len(diff["stopped_working"]), 1)
        self.assertTrue(diff["stopped_working"][0].startswith("VLESS + REALITY (gRPC) (now "))
        self.assertEqual(len(diff["methods"]), 2)  # shadowsocks unchanged
        out = compare.render_diff(diff)
        self.assertIn("Mode: filtered → throttled", out)
        self.assertIn("udp_liveness: 0 → 50 (+50)", out)
        self.assertIn("tls_freedom: 60 → 40 (-20)", out)
        self.assertIn("Now rated works: Hysteria2", out)
        self.assertIn("No longer rated works: VLESS + REALITY (gRPC) (now ", out)
        self.assertIn("VLESS + REALITY (gRPC): works 90 → partial 60", out)
        self.assertNotIn("Shadowsocks", out)

    def test_none_scores_and_new_keys(self):
        old = _profile()
        new = _profile()
        new["scores"]["real_throughput"] = None
        new["scores"]["bypass_capability"] = 30
        out = compare.render_diff(compare.diff_profiles(old, new))
        self.assertIn("real_throughput: 80 → —", out)
        self.assertIn("bypass_capability: — → 30", out)

    def test_deep_only_rows_not_compared(self):
        new = _profile()
        new["methods"].append({"id": "dns-tunnel", "label": "DNS tunnel",
                               "status": "partial", "score": 25})
        diff = compare.diff_profiles(_profile(), new)
        self.assertEqual(diff["only_in_one"], 1)
        self.assertEqual(diff["methods"], [])

    def test_core_gaming_server_and_my_protocols(self):
        old = _profile(gaming={"verdict": "ready"},
                       server_mode={"verdict": ["REALITY: yes", "UDP: no"]},
                       my_protocols={"results": [
                           {"protocol": "grpc", "host": "example.com",
                            "port": 443, "status": "works", "score": 80}]})
        new = copy.deepcopy(old)
        new["core"] = {"core": "either",
                       "line": "Best core for you: either Xray or sing-box"}
        new["gaming"]["verdict"] = "risky"
        new["server_mode"]["verdict"] = ["REALITY: no"]
        new["my_protocols"]["results"][0].update(status="partial", score=40)
        out = compare.render_diff(compare.diff_profiles(old, new))
        self.assertIn("Core: Best core for you: Xray → Best core for you: "
                      "either Xray or sing-box", out)
        self.assertIn("Gaming check: ready → risky", out)
        self.assertIn("Server mode: REALITY: yes → REALITY: no", out)
        self.assertIn("grpc example.com:443: works 80 → partial 40", out)

    def test_old_profiles_without_methods_are_recomputed(self):
        with open(SAMPLE, encoding="utf-8") as fh:
            old = json.load(fh)
        new = copy.deepcopy(old)
        new["results"]["udp"]["summary"]["stun_ok"] = 2
        diff = compare.diff_profiles(old, new)
        self.assertEqual(diff["recomputed"], ["old", "new"])
        self.assertTrue(diff["methods"])
        self.assertIn("recomputed", compare.render_diff(diff))

    def test_diff_is_json_serialisable(self):
        json.dumps(compare.diff_profiles(_profile(), _profile(mode="x")))


class TestCompareCli(unittest.TestCase):
    def _run(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = menu.main(argv)
        return code, buf.getvalue()

    def test_compare_two_files_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            a, b = os.path.join(td, "a.json"), os.path.join(td, "b.json")
            new = _profile()
            new["methods"][1].update(status="works", score=80)
            _write(a, _profile())
            _write(b, new)
            code, out = self._run(["--compare", a, b])
        self.assertEqual(code, 0)
        self.assertIn("Run comparison", out)
        self.assertIn("Now rated works: Shadowsocks 2022", out)

    def test_missing_or_broken_file_exit_two(self):
        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "bad.json")
            _write_text(bad, "{not json")
            code, out = self._run(["--compare", bad, os.path.join(td, "nope.json")])
        self.assertEqual(code, 2)
        self.assertIn("Cannot read profile", out)
        self.assertIn("Profile not found", out)


if __name__ == "__main__":
    unittest.main()


class TestSectionsNotRun(unittest.TestCase):
    """Field run 2026-12-27: "Gaming check: dont_queue → —" when the new
    scan simply did not run the gaming check."""

    def test_section_missing_in_new_is_not_a_change(self):
        old = _profile(gaming={"verdict": "dont_queue"},
                       server_mode={"verdict": ["REALITY: yes"]})
        out = compare.render_diff(compare.diff_profiles(old, _profile()))
        self.assertNotIn("Gaming check", out)
        self.assertNotIn("Server mode", out)

    def test_section_new_in_new_says_not_run(self):
        new = _profile(gaming={"verdict": "ready"})
        out = compare.render_diff(compare.diff_profiles(_profile(), new))
        self.assertIn("Gaming check: not run → ready", out)

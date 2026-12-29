"""Phase 5 (v0.8.5): clean UI, verdict wording, log settings."""

import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fwcheck import config, menu, profile as profile_mod, report, servermode, ui
from fwcheck.i18n import text


class TestVerdictWording(unittest.TestCase):
    def _result(self, bind_tcp, bind_udp):
        return {"egress_tcp": {"1.1.1.1:443": {"ok": True}},
                "bind_tcp": bind_tcp, "bind_udp": bind_udp,
                "dns": {"clean": True},
                "stability": {"received": 40, "sent": 40}}

    def test_field_case_in_use_and_denied_never_claims_bindable(self):
        # maintainer's server, 2026-12-14: all in_use/denied, old verdict
        # falsely claimed "a bindable TCP port measured".
        lines = servermode.verdict(self._result(
            {"443": "denied", "8443": "in_use", "30130": "in_use"},
            {"443": "denied", "30133": "in_use"}))
        self.assertIn("REALITY / TCP protocols: yes", lines[0])
        self.assertIn("already serving on port(s) 8443, 30130", lines[0])
        self.assertIn("443 denied", lines[0])
        self.assertIn("need root", lines[0])
        self.assertNotIn("bindable TCP port measured", lines[0])
        self.assertIn("already serving on port(s) 30133", lines[1])

    def test_free_port_says_free_to_bind(self):
        lines = servermode.verdict(self._result(
            {"443": "free"}, {"443": "free"}))
        self.assertIn("free to bind here", lines[0])
        self.assertIn(": yes", lines[0])

    def test_denied_only_is_no_with_root_hint(self):
        lines = servermode.verdict(self._result(
            {"443": "denied"}, {"443": "denied"}))
        self.assertIn(": no", lines[0])
        self.assertIn("need root", lines[0])
        self.assertIn(": no", lines[1])

    def test_render_tidy_no_raw_dicts_and_capped_label(self):
        result = self._result({"443": "denied", "8443": "in_use"},
                              {"30133": "in_use"})
        result.update({
            "dns": {"clean": False, "poisoned_domains": ["youtube.com"],
                    "doh": {"cloudflare": True}, "dot": {"dns.google": False}},
            "ip": {"ipv4": "172.26.6.41", "ipv6": None},
            "hints": {"default_route": "ens5", "nameservers": ["127.0.0.53"]},
            "time": {"plausible": True},
            "listening": {"tcp": [22, 443], "udp": [53], "source": "/proc/net"},
            "stability": {"loss_pct": 0.0, "received": 40, "sent": 40,
                          "jitter_ms": 0.5, "rtt_median_ms": 4.4},
            "perf": {"download": {"mbps": 50.0}, "upload": {"mbps": 26.67}},
        })
        result["verdict"] = servermode.verdict(result)
        rendered = servermode.render(result)
        self.assertNotIn("{'", rendered)
        self.assertNotIn("clean=", rendered)
        self.assertIn("DNS clean: no", rendered)
        self.assertIn("8443 in use", rendered)
        self.assertIn("short test, capped — not your full bandwidth", rendered)


class TestThroughputLabel(unittest.TestCase):
    def test_report_perf_line_labelled_capped(self):
        prof = {"mode": "normal-filtered", "scores": {},
                "results": {"perf": {
                    "download": {"mbps": 9.5, "complete": True, "max_gap_s": 0.2},
                    "upload": {"mbps": 0.7}}}}
        self.assertIn("short test, capped — not your full bandwidth",
                      report.render(prof))


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


class TestProgress(unittest.TestCase):
    def test_bar(self):
        self.assertEqual(ui.bar(0, 4, 8), "[░░░░░░░░]")
        self.assertEqual(ui.bar(4, 4, 8), "[████████]")
        self.assertIn("█", ui.bar(2, 4, 8))

    def test_non_tty_plain_lines_no_ansi(self):
        stream = io.StringIO()
        ticks = iter([0.0, 0.0, 1.0, 1.0, 2.5, 2.5])
        prog = ui.Progress(2, stream=stream, clock=lambda: next(ticks),
                           width=60)
        prog.start("dns")
        prog.done("dns")
        prog.start("tls")
        prog.done("tls", ok=False)
        prog.finish()
        out = stream.getvalue()
        self.assertIn("Running test group: dns", out)
        self.assertIn("✓ dns", out)
        self.assertIn("✗ tls", out)
        self.assertIn("2/2", out)
        self.assertNotIn("\r", out)
        self.assertNotIn("\x1b", out)

    def test_tty_redraws_with_bar_and_check(self):
        stream = FakeTTY()
        ticks = iter([0.0, 0.0, 1.0, 1.0])
        prog = ui.Progress(1, stream=stream, clock=lambda: next(ticks),
                           width=60)
        prog.start("dns")
        prog.done("dns")
        out = stream.getvalue()
        self.assertIn("\r", out)
        self.assertIn("✓ dns", out)
        self.assertIn("[", out)
        self.assertIn("1/1", out)

    def test_narrow_terminal_bar_shrinks(self):
        prog = ui.Progress(7, stream=io.StringIO(), width=44)
        self.assertLessEqual(prog._bar_width("stability"), 24)
        line = prog._line("✓", "stability", 12.3)
        self.assertLessEqual(len(line), 52)


class TestSettings(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_log_dir_persist_create_and_clear(self):
        target = os.path.join(self.tmp, "my logs")
        ok, detail = config.set_log_dir(target, self.tmp)
        self.assertTrue(ok)
        self.assertTrue(os.path.isdir(target))
        self.assertEqual(config.log_dir(self.tmp), target)
        ok, detail = config.set_log_dir("", self.tmp)
        self.assertTrue(ok)
        self.assertIsNone(config.log_dir(self.tmp))

    def test_log_dir_unwritable_rejected(self):
        blocker = os.path.join(self.tmp, "file")
        with open(blocker, "w") as fh:
            fh.write("x")
        ok, _detail = config.set_log_dir(os.path.join(blocker, "sub"),
                                         self.tmp)
        self.assertFalse(ok)
        self.assertIsNone(config.log_dir(self.tmp))

    def test_file_mode_persist_and_default(self):
        self.assertEqual(config.file_mode(self.tmp), "replace")
        self.assertTrue(config.set_file_mode("timestamped", self.tmp))
        self.assertEqual(config.file_mode(self.tmp), "timestamped")
        self.assertFalse(config.set_file_mode("bogus", self.tmp))
        self.assertEqual(config.file_mode(self.tmp), "timestamped")

    def test_timestamped_filename(self):
        prof = {"created_at": "2026-12-14T15:48:35+01:00"}
        self.assertEqual(profile_mod.timestamped_filename(prof),
                         "fwcheck-20261214-154835.json")

    def test_settings_strings(self):
        self.assertIn("on/off", text("en", "settings_2"))
        self.assertIn("Log folder", text("en", "settings_3"))
        self.assertIn("keep each run", text("en", "settings_4"))
        self.assertIn("Guide", text("en", "settings_5"))
        self.assertIn("{path}", text("en", "log_dir_example"))

    def test_log_dir_example_platform_aware(self):
        # Termux/Android marker wins on any system name.
        self.assertEqual(
            config.log_dir_example("Linux", {"TERMUX_VERSION": "0.118"}),
            "~/storage/shared/test")
        self.assertEqual(
            config.log_dir_example(
                "Linux", {"PREFIX": "/data/data/com.termux/files/usr"}),
            "~/storage/shared/test")
        win = config.log_dir_example("Windows", {})
        self.assertIn(r"Documents\fwcheck", win)
        self.assertNotIn("storage/shared", win)
        self.assertEqual(config.log_dir_example("Darwin", {}),
                         "~/Documents/fwcheck")
        self.assertEqual(config.log_dir_example("Linux", {}),
                         "~/Documents/fwcheck")


class TestExportHonorsSettings(unittest.TestCase):
    def _prof(self):
        return profile_mod.build({}, {}, "test", {"admin": False},
                                 tier="quick")

    def test_timestamped_copy_beside_previous(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state")
            logs = os.path.join(tmp, "logs")
            os.makedirs(state)
            config.set_log_dir(logs, state)
            config.set_file_mode("timestamped", state)
            prof = self._prof()
            with mock.patch.object(menu, "STATE_DIR", state), \
                    mock.patch.object(menu, "LAST_PROFILE",
                                      os.path.join(state, "last-profile.json")):
                menu._export(prof)
            # last-profile pointer still updated for Last results
            self.assertTrue(os.path.exists(
                os.path.join(state, "last-profile.json")))
            stamped = [f for f in os.listdir(logs)
                       if f.startswith("fwcheck-") and f.endswith(".json")]
            self.assertEqual(len(stamped), 1)

    def test_timestamped_mode_creates_only_json(self):
        # v0.8.7: one result file per run — timestamped mode writes
        # exactly one .json and no .log.
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state")
            logs = os.path.join(tmp, "logs")
            os.makedirs(state)
            config.set_log_dir(logs, state)
            config.set_file_mode("timestamped", state)
            with mock.patch.object(menu, "STATE_DIR", state), \
                    mock.patch.object(menu, "LAST_PROFILE",
                                      os.path.join(state, "last-profile.json")):
                menu._start_run()          # scan start
                menu._export(self._prof())  # scan end
            files = os.listdir(logs)
            self.assertEqual(len(files), 1)
            self.assertTrue(files[0].startswith("fwcheck-"))
            self.assertTrue(files[0].endswith(".json"))

    def test_replace_copy_in_log_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state")
            logs = os.path.join(tmp, "logs")
            os.makedirs(state)
            config.set_log_dir(logs, state)
            with mock.patch.object(menu, "STATE_DIR", state), \
                    mock.patch.object(menu, "LAST_PROFILE",
                                      os.path.join(state, "last-profile.json")):
                menu._export(self._prof())
            self.assertEqual(os.listdir(logs), ["last-profile.json"])


if __name__ == "__main__":
    unittest.main()

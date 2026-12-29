"""--watch: repeat the quick scan, save each run, print only changes.

No network: run_groups / the scan are mocked, sleep is a fake.
"""

import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

from fwcheck import config, menu, watch


def _prof(n, status="works", score=90):
    return {"created_at": f"2026-12-27T10:0{n}:00+01:00", "tier": "quick",
            "mode": "filtered", "scores": {"tls_freedom": 60},
            "methods": [{"id": "vless-reality-grpc",
                         "label": "VLESS + REALITY (gRPC)",
                         "status": status, "score": score}]}


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class TestWatchLoop(unittest.TestCase):
    def test_runs_saves_and_prints_only_changes(self):
        profs = [_prof(1), _prof(2), _prof(3, status="partial", score=60)]
        saved, out, sleeps = [], [], []
        clock = FakeClock()

        def run_once():
            clock.now += 30  # a scan takes 30 s
            return profs[len(saved)]

        def save(p):
            saved.append(p)
            return f"/tmp/run{len(saved)}.json"

        def sleep(s):
            sleeps.append(s)
            clock.now += s

        runs = watch.watch_loop(run_once, save, 300, sleep=sleep, clock=clock,
                                out=out.append, stamp=lambda: "T",
                                max_runs=3)
        self.assertEqual(runs, 3)
        self.assertEqual(saved, profs)
        text = "\n".join(out)
        self.assertIn("run 1 saved to /tmp/run1.json (baseline)", text)
        self.assertIn("run 2 saved to /tmp/run2.json", text)
        self.assertIn("no changes since the previous run", text)
        self.assertIn("No longer rated works: VLESS + REALITY (gRPC) (now ", text)
        self.assertNotIn("Run comparison", text)  # no header per run
        # interval counted from the start of each run: 300 - 30
        self.assertEqual(sleeps, [270, 270])

    def test_slow_scan_starts_next_run_immediately(self):
        clock = FakeClock()
        sleeps = []

        def run_once():
            clock.now += 400
            return _prof(1)

        watch.watch_loop(run_once, lambda p: "x", 300, sleep=sleeps.append,
                         clock=clock, out=lambda *_: None, max_runs=2)
        self.assertEqual(sleeps, [0.0])

    def test_ctrl_c_during_wait_stops_cleanly(self):
        out = []

        def sleep(_):
            raise KeyboardInterrupt

        runs = watch.watch_loop(lambda: _prof(1), lambda p: "x", 60,
                                sleep=sleep, out=out.append)
        self.assertEqual(runs, 1)
        self.assertIn("Watch stopped after 1 finished run(s).", out)

    def test_ctrl_c_during_scan_discards_that_run(self):
        calls = {"n": 0}
        saved = []

        def run_once():
            calls["n"] += 1
            if calls["n"] == 3:
                raise KeyboardInterrupt
            return _prof(calls["n"])

        out = []
        runs = watch.watch_loop(run_once, lambda p: saved.append(p) or "x",
                                60, sleep=lambda s: None, out=out.append)
        self.assertEqual(runs, 2)
        self.assertEqual(len(saved), 2)
        self.assertIn("Watch stopped after 2 finished run(s).", out)

    def test_show_first_called_once(self):
        shown = []
        watch.watch_loop(lambda: _prof(1), lambda p: "x", 60,
                         sleep=lambda s: None, out=lambda *_: None,
                         show_first=shown.append, max_runs=3)
        self.assertEqual(len(shown), 1)


class TestWatchCli(unittest.TestCase):
    def test_watch_saves_timestamped_files_in_log_folder(self):
        with tempfile.TemporaryDirectory() as td:
            state = os.path.join(td, "state")
            logs = os.path.join(td, "logs")
            os.makedirs(state)
            ok, _ = config.set_log_dir(logs, state)
            self.assertTrue(ok)
            profs = iter([_prof(1), _prof(2, status="partial", score=50)])
            stamps = iter(["20261227-100100", "20261227-100200"])
            sleeps = []

            def fake_sleep(s):
                sleeps.append(s)
                if len(sleeps) == 2:
                    raise KeyboardInterrupt

            def fake_start():
                menu._RUN_STAMP = next(stamps)

            buf = io.StringIO()
            with mock.patch.object(menu, "STATE_DIR", state), \
                    mock.patch.object(menu, "LAST_PROFILE",
                                      os.path.join(state, "last-profile.json")), \
                    mock.patch.object(menu, "run_groups",
                                      side_effect=lambda *a, **k: next(profs)) as rg, \
                    mock.patch.object(menu, "_start_run", side_effect=fake_start), \
                    mock.patch.object(menu, "_show"), \
                    mock.patch.object(menu, "_show_ranking"), \
                    mock.patch.object(watch.time, "sleep", side_effect=fake_sleep), \
                    contextlib.redirect_stdout(buf):
                code = menu.main(["--watch", "5"])
            self.assertEqual(code, 0)
            self.assertEqual(rg.call_count, 2)
            self.assertTrue(all(c.kwargs.get("quick") and c.kwargs.get("tier") == "quick"
                                for c in rg.call_args_list))
            files = sorted(os.listdir(logs))
            self.assertEqual(files, ["fwcheck-20261227-100100.json",
                                     "fwcheck-20261227-100200.json"])
            self.assertTrue(os.path.exists(os.path.join(state, "last-profile.json")))
            out = buf.getvalue()
            self.assertIn("No longer rated works: VLESS + REALITY (gRPC) (now ", out)
            self.assertIn("Watch stopped after 2 finished run(s).", out)
            self.assertAlmostEqual(sleeps[0], 300, delta=5)

    def test_watch_rejects_bad_combinations(self):
        for argv in (["--watch", "0.5"], ["--watch", "5", "--full"],
                     ["--watch", "5", "--json", "x.json"]):
            with self.assertRaises(SystemExit) as cm, \
                    contextlib.redirect_stderr(io.StringIO()):
                menu.main(argv)
            self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()

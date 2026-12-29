"""Form cancellation + graceful Ctrl+C/EOF (v0.9.2).

Field bug 2026-12-14: a form entered by mistake had no way
back; Ctrl+C closed the app with a KeyboardInterrupt traceback.
Every form prompt now cancels with empty Enter or 0 (0 only where
empty already means clear/default), saving nothing; Ctrl+C/EOF
mid-form returns to the menu, at the main menu exits with "Bye.".
"""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fwcheck import config, menu  # noqa: E402


def run_menu(state_dir, answers):
    """Drive menu.menu() with scripted answers; an answer that is an
    exception instance is raised instead of returned."""
    it = iter(answers)

    def fake_input(prompt=""):
        ans = next(it)
        if isinstance(ans, BaseException):
            raise ans
        return ans

    out = io.StringIO()
    with mock.patch.object(menu, "STATE_DIR", state_dir), \
            mock.patch.object(menu, "LAST_PROFILE",
                              os.path.join(state_dir, "last-profile.json")), \
            mock.patch("builtins.input", fake_input), \
            redirect_stdout(out):
        rc = menu.menu()
    return rc, out.getvalue()


class SettingsCancelTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_zero_backs_out_without_changing_settings(self):
        folder = os.path.join(self.dir, "results")
        config.set_log_dir(folder, self.dir)
        config.set_file_mode("timestamped", self.dir)
        # log folder 0, file mode empty, my server 0: nothing changes
        rc, _ = run_menu(self.dir, ["3", "3", "0",
                                    "4", "",
                                    "1", "0",
                                    "0", "0"])
        self.assertEqual(rc, 0)
        self.assertEqual(config.log_dir(self.dir), folder)
        self.assertEqual(config.file_mode(self.dir), "timestamped")

    def test_empty_still_means_default_for_log_folder(self):
        folder = os.path.join(self.dir, "results")
        config.set_log_dir(folder, self.dir)
        rc, _ = run_menu(self.dir, ["3", "3", "", "", "0", "0"])
        self.assertEqual(rc, 0)
        self.assertIsNone(config.log_dir(self.dir))


class ManualCancelTest(unittest.TestCase):
    def test_manual_empty_and_zero_go_back(self):
        d = tempfile.mkdtemp()
        for cancel in ("", "0"):
            rc, _ = run_menu(d, ["1", "4", cancel, "0", "0"])
            self.assertEqual(rc, 0)


class InterruptTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_ctrl_c_mid_form_returns_to_menu_no_traceback(self):
        rc, out = run_menu(self.dir, ["3", "1", KeyboardInterrupt(),
                                      "0", "0"])
        self.assertEqual(rc, 0)
        self.assertNotIn("Traceback", out)

    def test_eof_mid_form_returns_to_menu(self):
        rc, out = run_menu(self.dir, ["3", "3", EOFError(),
                                      "0", "0"])
        self.assertEqual(rc, 0)
        self.assertNotIn("Traceback", out)

    def test_ctrl_c_at_submenu_choice_goes_to_main(self):
        rc, out = run_menu(self.dir, ["3", KeyboardInterrupt(), "0"])
        self.assertEqual(rc, 0)
        self.assertIn("Bye.", out)

    def test_ctrl_c_at_main_menu_exits_cleanly(self):
        rc, out = run_menu(self.dir, [KeyboardInterrupt()])
        self.assertEqual(rc, 0)
        self.assertIn("Bye.", out)
        self.assertNotIn("Traceback", out)

    def test_eof_at_main_menu_exits_cleanly(self):
        rc, out = run_menu(self.dir, [EOFError()])
        self.assertEqual(rc, 0)
        self.assertIn("Bye.", out)

    def test_main_top_level_catches_interrupt(self):
        out = io.StringIO()
        with mock.patch.object(menu, "_dispatch",
                               side_effect=KeyboardInterrupt), \
                redirect_stdout(out):
            self.assertEqual(menu.main([]), 0)
        self.assertIn("Bye.", out.getvalue())


if __name__ == "__main__":
    unittest.main()

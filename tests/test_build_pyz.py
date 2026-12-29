"""tools/build_pyz.py: the single-file zipapp builds and runs --help."""

import os
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import build_pyz  # noqa: E402


class TestBuildPyz(unittest.TestCase):
    def test_builds_and_runs_help(self):
        with tempfile.TemporaryDirectory() as td:
            path = build_pyz.build(os.path.join(td, "fwcheck.pyz"))
            with zipfile.ZipFile(path) as zf:
                names = zf.namelist()
            self.assertIn("__main__.py", names)
            self.assertIn("fwcheck/menu.py", names)
            self.assertIn("fwcheck/i18n/en.json", names)
            self.assertIn("LICENSE", names)
            self.assertFalse([n for n in names if "__pycache__" in n])
            out = build_pyz.check(path)
            self.assertIn("--compare", out)

    def test_i18n_loads_inside_the_zipapp(self):
        # The menu's strings come from i18n/en.json; inside a zip there
        # is no directory to open it from, so it is read via pkgutil.
        with tempfile.TemporaryDirectory() as td:
            path = build_pyz.build(os.path.join(td, "fwcheck.pyz"))
            code = ("import sys; sys.path.insert(0, sys.argv[1]); "
                    "from fwcheck.i18n import text; print(text('en', 'app_title'))")
            proc = subprocess.run([sys.executable, "-c", code, path],
                                  capture_output=True, text=True, timeout=60,
                                  cwd=td)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotEqual(proc.stdout.strip(), "app_title")
            self.assertTrue(proc.stdout.strip())


if __name__ == "__main__":
    unittest.main()

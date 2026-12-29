#!/usr/bin/env python3
"""Build the single-file fwcheck.pyz (a Python zipapp).

    python3 tools/build_pyz.py                 # -> dist/fwcheck.pyz
    python3 tools/build_pyz.py -o out.pyz --check

The archive holds the fwcheck package (no __pycache__), the LICENSE,
and a __main__.py that calls fwcheck.menu.main — the same entry point
fwcheck.py uses. Run it with any Python 3.9+:  python3 fwcheck.pyz
Standard library only. --check runs the built file with --help and
fails unless it exits 0. Used by .github/workflows/release.yml.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipapp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MAIN = '''"""fwcheck zipapp entry point (built by tools/build_pyz.py)."""
import sys

from fwcheck.menu import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
'''


def build(out_path, root=ROOT):
    out_path = os.path.abspath(out_path)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        stage = os.path.join(td, "app")
        shutil.copytree(os.path.join(root, "fwcheck"),
                        os.path.join(stage, "fwcheck"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copy2(os.path.join(root, "LICENSE"), stage)
        with open(os.path.join(stage, "__main__.py"), "w",
                  encoding="utf-8") as fh:
            fh.write(MAIN)
        zipapp.create_archive(stage, out_path,
                              interpreter="/usr/bin/env python3",
                              compressed=True)
    return out_path


def check(pyz_path):
    """Run the archive with --help; raise if it does not exit 0."""
    proc = subprocess.run([sys.executable, pyz_path, "--help"],
                          capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 or "usage: fwcheck" not in proc.stdout:
        raise SystemExit(f"{pyz_path} --help failed "
                         f"(exit {proc.returncode}):\n{proc.stdout}{proc.stderr}")
    return proc.stdout


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-o", "--output",
                        default=os.path.join(ROOT, "dist", "fwcheck.pyz"),
                        help="output file (default: dist/fwcheck.pyz)")
    parser.add_argument("--check", action="store_true",
                        help="run the built file with --help and fail if it errors")
    args = parser.parse_args(argv)
    path = build(args.output)
    print(f"built {path} ({os.path.getsize(path)} bytes)")
    if args.check:
        check(path)
        print("check ok: --help runs from the zipapp")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

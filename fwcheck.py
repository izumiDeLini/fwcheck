#!/usr/bin/env python3
"""fwcheck launcher.

Clone-and-run entry point:  python3 fwcheck.py
All logic lives in the `fwcheck` package next to this file.
Standard library only — no installation step.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fwcheck.menu import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

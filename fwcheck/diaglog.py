"""Timestamped diagnostic log — the professional user's debugging trail.

Every probe the engine makes can be recorded here: what was sent, what came
back, timings, and the decisions taken. Since v0.8.7 the JSON result file alone is the menu output;
this log is written only when a script explicitly passes --log,
because it can contain network
details (resolver addresses, the public IP) that are the user's to share.
"""

import datetime
import threading


def _now():
    return datetime.datetime.now().astimezone().isoformat(timespec="milliseconds")


class DiagLog:
    def __init__(self, path=None, debug=False):
        self.path = path
        self.debug_enabled = debug
        self._fh = open(path, "a", encoding="utf-8") if path else None
        self._lock = threading.Lock()

    def _write(self, level, msg):
        line = f"{_now()} [{level}] {msg}"
        if self._fh:
            with self._lock:
                self._fh.write(line + "\n")
                self._fh.flush()

    def info(self, msg):
        self._write("INFO", msg)

    def debug(self, msg):
        if self.debug_enabled:
            self._write("DEBUG", msg)

    def warn(self, msg):
        self._write("WARN", msg)

    def error(self, msg):
        self._write("ERROR", msg)

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None

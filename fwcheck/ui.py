"""Clean terminal UI helpers (roadmap phase 5, v0.8.5).

Stdlib only. The progress display adapts to the terminal: on a TTY
it redraws one line in place with a filling bar and a check mark per
finished group; when output is piped or logged it prints plain lines
only — no ANSI escapes, no carriage returns — so logs stay readable.
Narrow terminals (Termux on a phone) get a shorter bar, never a
wrapped mess.
"""

import shutil
import sys
import time


def safe_write(stream, text):
    """stream.write that never dies on a character the stream's
    encoding lacks. Windows pipes/redirects use the ANSI code page
    (cp1252), which has no ✓ ✗ █ ░: the quick scan crashed with
    UnicodeEncodeError there (found by the Windows CI job). Such
    characters are written as "?" instead."""
    try:
        stream.write(text)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "ascii"
        stream.write(text.encode(enc, "replace").decode(enc, "replace"))


def make_output_safe(streams=None):
    """Let print() replace unencodable characters instead of raising
    (same Windows code-page issue, for the reports and the ranking
    bars). Called once by the CLI entry point; a no-op on UTF-8."""
    for stream in streams or (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if enc in ("utf8", "utf8sig"):
            continue
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def bar(done, total, width=20):
    """[████░░░░] for done/total; width is the inside cell count."""
    width = max(4, width)
    frac = (done / total) if total else 1.0
    filled = max(0, min(width, round(frac * width)))
    return "[" + "█" * filled + "░" * (width - filled) + "]"


def header(title, width=40):
    return f"{title}\n{'=' * min(width, max(len(title), 10))}"


class Progress:
    """Per-group scan progress: bar, group name, check mark, elapsed."""

    def __init__(self, total, stream=None, clock=time.perf_counter,
                 width=None):
        self.total = max(1, total)
        self.done_count = 0
        self.stream = stream if stream is not None else sys.stdout
        self.clock = clock
        self.started = clock()
        self._group_started = None
        try:
            self.tty = bool(self.stream.isatty())
        except Exception:
            self.tty = False
        if width is None:
            try:
                width = shutil.get_terminal_size().columns
            except Exception:
                width = 80
        self.width = width

    def _bar_width(self, label):
        # Keep the whole line inside the terminal: label + bar +
        # " 3/7  12.3s" overhead. Phone terminals are ~44-60 cols.
        overhead = len(label) + 16
        return max(8, min(24, self.width - overhead))

    def _line(self, mark, label, elapsed):
        return (f"{mark} {label:<10} "
                f"{bar(self.done_count, self.total, self._bar_width(label))} "
                f"{self.done_count}/{self.total}  {elapsed:.1f}s")

    def start(self, label):
        self._group_started = self.clock()
        if self.tty:
            safe_write(self.stream, "\r" + self._line(
                "…", label, self.clock() - self.started))
            self.stream.flush()
        else:
            safe_write(self.stream, f"Running test group: {label}\n")
            self.stream.flush()

    def done(self, label, ok=True):
        self.done_count += 1
        elapsed = self.clock() - self.started
        mark = "✓" if ok else "✗"
        line = self._line(mark, label, elapsed)
        if self.tty:
            # Clear the in-place line, then leave the finished row.
            safe_write(self.stream,
                       "\r" + " " * min(self.width, len(line) + 8)
                       + "\r" + line + "\n")
        else:
            safe_write(self.stream, line + "\n")
        self.stream.flush()

    def finish(self):
        elapsed = self.clock() - self.started
        safe_write(self.stream, f"✓ Done in {elapsed:.1f}s\n")
        self.stream.flush()
        return elapsed

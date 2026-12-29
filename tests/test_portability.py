"""Cross-platform behaviour found by the Windows/macOS CI jobs."""

import errno
import io
import unittest

from fwcheck import servermode, ui


class _Sock:
    def __init__(self, err):
        self.err = err

    def bind(self, addr):
        if self.err is not None:
            raise OSError(self.err, "boom")

    def close(self):
        pass


class TestBindErrnoPortable(unittest.TestCase):
    def test_in_use_and_denied_use_this_os_errno(self):
        # EADDRINUSE is 98 on Linux, 48 on macOS, 10048 on Windows; the
        # code compared with the literal 98, so macOS/Windows in-use
        # ports showed as "error:OSError".
        cases = [(errno.EADDRINUSE, "in_use"), (errno.EACCES, "denied"),
                 (errno.EPERM, "denied")]
        for name, want in (("WSAEADDRINUSE", "in_use"), ("WSAEACCES", "denied")):
            if hasattr(errno, name):  # Windows only
                cases.append((getattr(errno, name), want))
        for code, want in cases:
            out = servermode.bind_test([443], "tcp",
                                       sock_factory=lambda p, c=code: _Sock(c))
            self.assertEqual(out, {"443": want}, code)


class TestOutputOnLegacyCodePage(unittest.TestCase):
    def _cp1252(self):
        return io.TextIOWrapper(io.BytesIO(), encoding="cp1252")

    def test_progress_never_raises_on_cp1252(self):
        stream = self._cp1252()
        progress = ui.Progress(2, stream=stream, clock=lambda: 0.0)
        progress.start("dns")
        progress.done("dns", ok=True)
        progress.done("udp", ok=False)
        progress.finish()
        stream.flush()
        text = stream.buffer.getvalue().decode("cp1252")
        self.assertIn("dns", text)
        self.assertIn("?", text)  # ✓ ✗ █ written as ?

    def test_make_output_safe_lets_print_replace(self):
        stream = self._cp1252()
        ui.make_output_safe([stream])
        print("✓ █ ok", file=stream)
        stream.flush()
        self.assertIn(b"ok", stream.buffer.getvalue())

    def test_make_output_safe_leaves_utf8_alone(self):
        stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        ui.make_output_safe([stream])
        self.assertEqual(stream.errors, "strict")


if __name__ == "__main__":
    unittest.main()

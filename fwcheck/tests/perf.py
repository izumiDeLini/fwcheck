"""Group: performance and throttling.

The question is not "how fast is this line once" but "does a real flow
survive": some firewalls let a connection start and then strangle it
after a packet or byte count, and some crush upload while download
looks fine (the silent killer of calls and file sends). So this group
measures a staged download over time and the upload separately.

Uses Cloudflare's public speed endpoints as the control host.
Standard library only; volumes are small and capped.
"""

import os
import time
import urllib.request

from .. import net

GROUP = {"id": "perf", "title": "Performance and throttling"}

DOWN_URL = "https://speed.cloudflare.com/__down?bytes={n}"
UP_URL = "https://speed.cloudflare.com/__up"
DOWN_BYTES = 10_000_000  # v0.9.4 deep: longer capped transfer
UP_BYTES = 1_000_000
CHUNK = 65536
STALL_GAP_S = 3.0


def _mbps(nbytes, seconds):
    if not seconds:
        return None
    return round(nbytes * 8 / seconds / 1_000_000, 3)


def download_test(log, nbytes=DOWN_BYTES):
    url = DOWN_URL.format(n=nbytes)
    req = urllib.request.Request(url, headers={"User-Agent": "fwcheck/0.3"})
    started = time.perf_counter()
    got = 0
    max_gap = 0.0
    per_second = []
    bucket_start = started
    bucket_bytes = 0
    error = None
    last_byte = None
    try:
        with net.urlopen(req, timeout=10) as resp:
            last_byte = time.perf_counter()
            while got < nbytes:
                t0 = time.perf_counter()
                # read1, not read: read(CHUNK) waits for a full chunk, so
                # a slow drip is undercounted as 0 bytes (same bug fixed
                # in the server group in 0.6.1).
                chunk = resp.read1(CHUNK)
                t1 = time.perf_counter()
                if not chunk:
                    break
                max_gap = max(max_gap, t1 - t0)
                last_byte = t1
                got += len(chunk)
                bucket_bytes += len(chunk)
                if t1 - bucket_start >= 1.0:
                    per_second.append(bucket_bytes)
                    bucket_start = t1
                    bucket_bytes = 0
    except Exception as exc:  # a dead flow is the measurement
        error = type(exc).__name__
    if bucket_bytes:
        per_second.append(bucket_bytes)
    ended = time.perf_counter()
    duration = round(ended - started, 2)
    complete = got >= nbytes
    # The silence between the last byte and the timeout is a gap too:
    # field run 2026-12-27 froze ~10 s after 62 KB and logged max_gap 0.
    if not complete and last_byte is not None:
        max_gap = max(max_gap, ended - last_byte)
    result = {
        "requested_bytes": nbytes,
        "received_bytes": got,
        "complete": complete,
        "duration_s": duration,
        "mbps": _mbps(got, duration),
        "max_gap_s": round(max_gap, 2),
        "stalled": (not complete) or max_gap > STALL_GAP_S,
        "per_second_bytes": per_second[:30],
        "error": error,
        "freeze_after_bytes": freeze_after(got, complete, max_gap, per_second),
    }
    log.info(f"perf download: {result}")
    return result


FREEZE_MAX_BYTES = 256 * 1024
FREEZE_MIN_GAP_S = 5.0


def freeze_after(got, complete, max_gap, per_second):
    """Bytes received before the flow froze, or None.

    A freeze is a flow that delivers its first bytes quickly (all in
    the first one or two seconds), stays under 256 KB, then goes silent
    for 5 s or more. That is a byte-count cutoff on the path, not slow
    bandwidth (field run 2026-12-27: 30-66 KB then nothing, every run)."""
    if complete or not got or got > FREEZE_MAX_BYTES:
        return None
    if max_gap < FREEZE_MIN_GAP_S or len(per_second) > 2:
        return None
    return got


class _CountingBody:
    """File-like request body that counts bytes handed to the socket,
    so an upload that dies midway still reports what left (it used to
    report 0 on any error)."""

    def __init__(self, data, blocksize=16384):
        self._data = data
        self._pos = 0
        self.sent = 0
        self._blocksize = blocksize

    def read(self, size=-1):
        if size is None or size < 0:
            size = self._blocksize
        chunk = self._data[self._pos:self._pos + size]
        self._pos += len(chunk)
        self.sent = self._pos
        return chunk


def upload_test(log, nbytes=UP_BYTES):
    body = _CountingBody(os.urandom(nbytes))
    req = urllib.request.Request(
        UP_URL, data=body,
        headers={"User-Agent": "fwcheck/0.3",
                 "Content-Type": "application/octet-stream",
                 "Content-Length": str(nbytes)},
    )
    started = time.perf_counter()
    error = None
    try:
        with net.urlopen(req, timeout=15) as resp:
            resp.read()
    except Exception as exc:
        error = type(exc).__name__
    duration = round(time.perf_counter() - started, 2)
    # A body read is "handed to the local stack", not delivered; the
    # last block may still sit in the send buffer when the flow dies.
    sent = nbytes if error is None else body.sent
    result = {
        "sent_bytes": sent,
        "requested_bytes": nbytes,
        "duration_s": duration,
        "mbps": _mbps(nbytes, duration) if error is None else None,
        "error": error,
    }
    log.info(f"perf upload: {result}")
    return result


def run(ctx):
    log = ctx.log
    if getattr(ctx, "quick", False):
        from ..tiers import QUICK_DOWN_BYTES, QUICK_UP_BYTES

        return {
            "download": download_test(log, nbytes=QUICK_DOWN_BYTES),
            "upload": upload_test(log, nbytes=QUICK_UP_BYTES),
        }
    return {"download": download_test(log), "upload": upload_test(log)}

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
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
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
    duration = round(time.perf_counter() - started, 2)
    complete = got >= nbytes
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
    }
    log.info(f"perf download: {result}")
    return result


def upload_test(log, nbytes=UP_BYTES):
    data = os.urandom(nbytes)
    req = urllib.request.Request(
        UP_URL, data=data, headers={"User-Agent": "fwcheck/0.3", "Content-Type": "application/octet-stream"}
    )
    started = time.perf_counter()
    error = None
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
    except Exception as exc:
        error = type(exc).__name__
    duration = round(time.perf_counter() - started, 2)
    result = {
        "sent_bytes": nbytes if error is None else 0,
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

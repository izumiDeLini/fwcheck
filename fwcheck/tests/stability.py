"""Group: packet loss and jitter (path stability).

No root/admin needed: sequential ping-pong DNS queries over UDP to a
resolver the tool already uses (1.1.1.1) — send one query, wait for
its reply (unique transaction id) or a short timeout, then send the
next. Never more than one probe in flight (v0.8.1): the v0.8.0 burst
(50 ms spacing, replies collected afterwards) queued replies on the
path/resolver and inflated RTT absurdly in the field (median
1513 ms while ordinary DNS RTTs were 30-55 ms; loss 0%, stability
90). A query with no matching reply before its timeout counts as
lost. From the replies we compute loss %, jitter (mean absolute
successive RTT difference), and median/p95 RTT.

Honesty: this measures loss/jitter on the path to that one endpoint
(1.1.1.1:53/udp), not "the internet" in general — the result is
labelled with its target everywhere it is shown. If no probe can run,
the summary carries no numbers and scoring stays None.
"""

import socket
import struct
import time

GROUP = {"id": "stability", "title": "Packet loss and jitter"}

TARGET = ("1.1.1.1", 53)
QUERY_NAME = "example.com"  # control name, resolves anywhere
QUICK_COUNT = 20
DEEP_COUNT = 150  # v0.9.4 deep: larger sample, duration not critical
GAP_S = 0.02               # small pause between ping-pong probes
PROBE_TIMEOUT_S = 1.0      # per-probe reply wait; worst case bounded:
                           # quick 20 s, deep 60 s if every probe is lost


def _build_query(qid):
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in QUERY_NAME.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def compute_stats(sent, rtts_ms):
    """Pure stats from probe outcomes. rtts_ms in reply order."""
    if not sent:
        return None
    received = len(rtts_ms)
    loss_pct = round(100.0 * (sent - received) / sent, 1)
    stats = {"sent": sent, "received": received, "loss_pct": loss_pct,
             "jitter_ms": None, "rtt_median_ms": None, "rtt_p95_ms": None}
    if rtts_ms:
        ordered = sorted(rtts_ms)
        n = len(ordered)
        stats["rtt_median_ms"] = round(ordered[n // 2] if n % 2
                                       else (ordered[n // 2 - 1] + ordered[n // 2]) / 2, 1)
        stats["rtt_p95_ms"] = round(ordered[min(n - 1, int(0.95 * n))], 1)
    if len(rtts_ms) >= 2:
        diffs = [abs(b - a) for a, b in zip(rtts_ms, rtts_ms[1:])]
        stats["jitter_ms"] = round(sum(diffs) / len(diffs), 1)
    return stats


def probe_series(count, log, target=None, sock_factory=None, sleep=time.sleep,
                 clock=time.perf_counter, gap_s=GAP_S,
                 probe_timeout_s=PROBE_TIMEOUT_S):
    """Sequential ping-pong DNS probes; return per-probe RTT list.

    One entry per probe, in send order: RTT ms, or None when lost.
    One probe in flight at a time (v0.8.1) so the measurement never
    queues its own replies. Gaming mode (v0.8.2) uses the raw series
    for loss runs / stalls; probe_burst() summarises it.
    """
    factory = sock_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock = factory()
    series = []
    try:
        for i in range(count):
            qid = (0xF000 + i) & 0xFFFF
            try:
                sock.sendto(_build_query(qid), target or TARGET)
            except OSError as exc:
                log.info(f"stability send {i}: FAIL {type(exc).__name__}")
                series.append(None)
                continue
            started = clock()
            deadline = started + probe_timeout_s
            while True:
                remaining = deadline - clock()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    data, _addr = sock.recvfrom(2048)
                except OSError:
                    break
                if len(data) < 2:
                    continue
                (got,) = struct.unpack(">H", data[:2])
                if got == qid:
                    series.append((clock() - started) * 1000)
                    break
                # Late reply to an earlier probe: ignore, keep waiting
                # for this probe's own reply until its deadline.
            if len(series) == i:
                series.append(None)  # timed out: lost
            if i + 1 < count:
                sleep(gap_s)
    finally:
        sock.close()
    return series


def probe_burst(count, log, **kw):
    """Ping-pong probes summarised by compute_stats(). Name kept."""
    series = probe_series(count, log, **kw)
    stats = compute_stats(count, [r for r in series if r is not None])
    log.info(f"stability target={TARGET[0]}:{TARGET[1]} {stats}")
    return stats


def run(ctx):
    count = QUICK_COUNT if getattr(ctx, "quick", False) else DEEP_COUNT
    summary = probe_burst(count, ctx.log)
    return {"target": f"{TARGET[0]}:{TARGET[1]}/udp", "summary": summary}

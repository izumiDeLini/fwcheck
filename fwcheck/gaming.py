"""Gaming check (roadmap phase 2, v0.8.2): ready to play?

Run before entering a match, on whatever connection is active right
now — plain internet, or the gaming/VPN service already switched on.
The point is a decisive answer BEFORE queueing, so a bad connection
does not ruin a match or earn a disconnect penalty (Dota 2 & co.).

Measurement (~1-2 min worst case, typically well under a minute,
no root): sequential ping-pong stability samples — 160 DNS/UDP
probes to 1.1.1.1:53 (primary, drives the verdict) plus 80 to a
second target 8.8.8.8:53 (corroboration: one bad anycast path must
not condemn a fit connection, and agreement makes loss/jitter
trustworthy), one in flight — plus 20 TCP-connect RTT samples to
1.1.1.1:443. v0.9.4 (the maintainer: accuracy over speed). Metrics: median RTT, p95 RTT, jitter, packet loss %,
longest loss run (stall), disconnect-risk estimate.

Verdict thresholds (documented in docs/gaming.md):
- READY:        loss 0%, jitter < 20 ms, p95 < 150 ms, median < 100 ms,
                no lost probe at all.
- DON'T QUEUE:  loss > 5%, or jitter > 80 ms, or a stall of 2+ lost
                probes in a row (~2 s+ of silence), or p95 > 400 ms,
                or median > 250 ms, or nothing answered.
- RISKY:        everything in between — playable, expect lag spikes.

Calibration: a real Iran path measured 2026-12-14 (loss 0%, jitter
64-71 ms, median ~51 ms, p95 ~221 ms) lands RISKY, which matches
reality: no disconnects, but visible spikes.

Honesty: this measures the path to the probe endpoint, not the game
server itself. A good verdict means your connection is fit; the game
server can still be far or busy. The output says so.
"""

import datetime
import socket
import time

from .tests import stability

PROBE_COUNT = 160         # primary ping-pong UDP probes
SECOND_TARGET = ("8.8.8.8", 53)
SECOND_COUNT = 80         # corroboration sample on a second path
TCP_SAMPLES = 20          # TCP connect timings to 1.1.1.1:443
TCP_TARGET = ("1.1.1.1", 443)
TCP_TIMEOUT_S = 2.0


def metrics_from_series(series, probe_timeout_s=stability.PROBE_TIMEOUT_S):
    """Pure gaming metrics from a per-probe RTT series (None = lost)."""
    sent = len(series)
    rtts = [r for r in series if r is not None]
    stats = stability.compute_stats(sent, rtts) or {}
    # Longest run of consecutive lost probes -> stall estimate. Each
    # lost probe burned its full reply timeout, so run x timeout is a
    # fair lower bound on the silent gap a game would feel.
    longest_run = run = 0
    for r in series:
        run = run + 1 if r is None else 0
        longest_run = max(longest_run, run)
    return {
        "sent": sent,
        "received": len(rtts),
        "loss_pct": stats.get("loss_pct"),
        "jitter_ms": stats.get("jitter_ms"),
        "rtt_median_ms": stats.get("rtt_median_ms"),
        "rtt_p95_ms": stats.get("rtt_p95_ms"),
        "rtt_max_ms": round(max(rtts), 1) if rtts else None,
        "longest_loss_run": longest_run,
        "longest_stall_s": round(longest_run * probe_timeout_s, 1),
    }


def verdict_for(m):
    """READY / RISKY / DON'T QUEUE from metrics. Pure, thresholded."""
    if not m or not m.get("received"):
        return "dont_queue"
    loss = m.get("loss_pct") or 0.0
    jitter = m.get("jitter_ms")
    median = m.get("rtt_median_ms")
    p95 = m.get("rtt_p95_ms")
    if (loss > 5 or (jitter is not None and jitter > 80)
            or m.get("longest_loss_run", 0) >= 2
            or (p95 is not None and p95 > 400)
            or (median is not None and median > 250)):
        return "dont_queue"
    if (loss == 0 and jitter is not None and jitter < 20
            and p95 is not None and p95 < 150
            and median is not None and median < 100
            and m.get("longest_loss_run", 0) == 0):
        return "ready"
    return "risky"


def disconnect_risk(m, verdict):
    if verdict == "dont_queue":
        return "high"
    if verdict == "ready":
        return "low"
    # RISKY splits: any real loss or a stall means a disconnect is
    # plausible; pure jitter/p95 spikes usually just lag.
    if (m.get("loss_pct") or 0) > 0 or m.get("longest_loss_run", 0) >= 1:
        return "moderate"
    return "low"


_MEANING = {
    "ready": "Your connection is fit for a match: stable ping, no loss. "
             "Queue with confidence.",
    "risky": "Playable, but expect lag spikes during the match. "
             "A disconnect is unlikely, yet ranked is a gamble — "
             "a casual game first is the safe test.",
    "dont_queue": "High disconnect risk — do not queue ranked. "
                  "A dropped match can mean a penalty; fix the "
                  "connection (or switch service) and test again.",
}

_HEADLINE = {
    "ready": "READY — go play",
    "risky": "RISKY — playable, expect spikes",
    "dont_queue": "DON'T QUEUE — connection not fit for a match",
}


def tcp_sample(log, samples=TCP_SAMPLES, connect=None, clock=time.perf_counter):
    """TCP connect RTT sample; failures counted, never hidden."""
    rtts, failures = [], 0
    for _ in range(samples):
        started = clock()
        try:
            if connect is not None:
                connect(TCP_TARGET, TCP_TIMEOUT_S)
            else:
                with socket.create_connection(TCP_TARGET, timeout=TCP_TIMEOUT_S):
                    pass
            rtts.append((clock() - started) * 1000)
        except OSError:
            failures += 1
    stats = stability.compute_stats(samples, rtts) or {}
    out = {"target": f"{TCP_TARGET[0]}:{TCP_TARGET[1]}/tcp",
           "samples": samples, "failures": failures,
           "rtt_median_ms": stats.get("rtt_median_ms")}
    log.info(f"gaming tcp {out}")
    return out


def run(log):
    """Run the gaming check; return the profile 'gaming' section."""
    series = stability.probe_series(PROBE_COUNT, log)
    m = metrics_from_series(series)
    verdict = verdict_for(m)
    second_series = stability.probe_series(SECOND_COUNT, log, target=SECOND_TARGET)
    second = metrics_from_series(second_series)
    result = {
        "tested_at": datetime.datetime.now().astimezone()
                     .isoformat(timespec="seconds"),
        "target": f"{stability.TARGET[0]}:{stability.TARGET[1]}/udp",
        "metrics": m,
        "second_target": f"{SECOND_TARGET[0]}:{SECOND_TARGET[1]}/udp",
        "second_metrics": second,
        "tcp": tcp_sample(log),
        "verdict": verdict,
        "disconnect_risk": disconnect_risk(m, verdict),
    }
    log.info(f"gaming verdict={verdict} metrics={m}")
    return result


def render(result):
    """Verdict first, numbers behind it, one plain meaning line."""
    m = result.get("metrics") or {}
    verdict = result.get("verdict", "dont_queue")
    lines = [
        "Gaming check — ready to play?",
        "=" * 40,
        _HEADLINE.get(verdict, verdict),
        "",
        f"Packet loss: {m.get('loss_pct')}% "
        f"({m.get('received')}/{m.get('sent')} replies)",
        f"Ping median: {m.get('rtt_median_ms')} ms   "
        f"p95: {m.get('rtt_p95_ms')} ms   max: {m.get('rtt_max_ms')} ms",
        f"Jitter: {m.get('jitter_ms')} ms   "
        f"longest stall: {m.get('longest_stall_s')} s",
        f"Disconnect risk: {result.get('disconnect_risk')}",
    ]
    second = result.get("second_metrics") or {}
    if second:
        lines.append(
            f"Second path ({result.get('second_target')}): loss "
            f"{second.get('loss_pct')}%, jitter {second.get('jitter_ms')} ms, "
            f"median {second.get('rtt_median_ms')} ms "
            f"({second.get('received')}/{second.get('sent')} replies)")
    tcp = result.get("tcp") or {}
    if tcp:
        lines.append(
            f"TCP connect median: {tcp.get('rtt_median_ms')} ms "
            f"({tcp.get('failures')} failures)")
    lines.append("")
    lines.append(_MEANING.get(verdict, ""))
    lines.append(
        f"Measured on the path to {result.get('target')} — your "
        "connection, not the game server itself.")
    return "\n".join(lines)


def verdict_line(result):
    """One-line summary for Last results."""
    m = result.get("metrics") or {}
    return (f"Last gaming check: {_HEADLINE.get(result.get('verdict'), '?')} "
            f"(loss {m.get('loss_pct')}%, jitter {m.get('jitter_ms')} ms, "
            f"median {m.get('rtt_median_ms')} ms)")

"""Scoring: raw test results -> five sub-scores + a connection-mode label.

Rules (docs/scoring.md). A sub-score is only computed when its group ran;
missing groups stay None — a partial profile must never pretend to be a
full measurement.
"""

SUB_SCORES = ["dns_health", "tls_freedom", "udp_liveness", "real_throughput", "stability", "bypass_capability"]


def score_dns(dns):
    """0-100 from the DNS group results."""
    if not dns:
        return None
    score = 100
    canary = dns.get("canary", {})
    # Poisoned answers from the system resolver are the heaviest signal.
    score -= 15 * len(canary.get("system_poisoned_domains", []))
    score -= 10 * len(canary.get("system_failed_domains", []))
    if not canary.get("control_ok", True):
        score -= 20  # even control domains fail: DNS is deeply broken/whitelisted
    # Clean public resolvers and encrypted DNS each restore some trust.
    clean_public = 0
    for label, entry in dns.get("resolvers", {}).items():
        if label == "system":
            continue
        if all(not v["poisoned"] for v in entry.values()) and any(v["ips"] for v in entry.values()):
            clean_public += 1
    if clean_public == 0:
        score -= 15
    # Only penalise encrypted DNS when it was actually probed: the
    # quick tier skips DoH/DoT (empty dicts), and "not measured" must
    # not be scored as "unreachable" (v0.7.6).
    doh, dot = dns.get("doh", {}), dns.get("dot", {})
    doh_ok = sum(1 for v in doh.values() if v.get("ok"))
    dot_ok = sum(1 for v in dot.values() if v.get("ok"))
    if (doh or dot) and doh_ok == 0 and dot_ok == 0:
        score -= 10
    return max(0, min(100, score))


def score_tls(tls, web=None):
    """0-100 from the TLS/SNI matrix results.

    Tier-fair (v0.7.6): the blocked-name penalty is proportional to
    the fraction of blocked probes punished, not a flat charge per
    probe — the quick tier probes 2 blocked names, deep probes 4,
    and the same network must not score 16 quick and 52 deep. And
    when the control-IP allowed probe fails but web sites completed
    TLS, that is a name/IP-specific failure, not dead TLS.
    """
    if not tls:
        return None
    summary = tls.get("summary", {})
    score = 100
    if not summary.get("allowed_ok"):
        sites = (web or {}).get("sites", {})
        web_tls_ok = any(
            (s.get("stages") or {}).get("tls", {}).get("outcome") == "ok"
            for s in sites.values())
        # -60: even an allowed name fails and nothing completed TLS.
        # -20: handshakes complete elsewhere; this control path failed.
        score -= 20 if web_tls_ok else 60
    blocked_bad = summary.get("blocked_reset", 0) + summary.get("blocked_timeout", 0)
    blocked_total = blocked_bad + summary.get("blocked_ok", 0)
    if blocked_total:
        score -= round(48 * blocked_bad / blocked_total)
    if blocked_total and summary.get("random_outcome") not in (None, "ok"):
        score -= 10  # unfamiliar names are punished too, not just listed ones
    return max(0, min(100, score))


def score_perf(perf, server=None):
    """0-100 from the performance group results.

    The control-server transfers count too when they ran (v0.7.6):
    a profile whose own-server download and upload both stalled
    must not claim 100/100 throughput on a Cloudflare download alone.
    """
    if not perf:
        return None
    score = 100
    down = perf.get("download", {})
    up = perf.get("upload", {})
    if not down.get("complete"):
        score -= 50  # the flow died before finishing: throttling signature
    if down.get("max_gap_s", 0) > 3:
        score -= 15
    d_mbps = down.get("mbps") or 0
    if d_mbps < 1:
        score -= 20
    elif d_mbps < 5:
        score -= 10
    u_mbps = up.get("mbps")
    if u_mbps is None:
        score -= 10
    elif u_mbps < 0.1:
        score -= 30  # the measured "calls die, files never send" zone
    elif u_mbps < 0.5:
        score -= 15
    elif u_mbps < 1:
        score -= 10  # thin upload is not a perfect score either
    if server:
        for key in ("download", "upload"):
            transfer = server.get(key) or {}
            if transfer.get("stalled"):
                score -= 15  # own-server flow died mid-transfer
    return max(0, min(100, score))


def score_udp(udp):
    """0-100 from the UDP/QUIC group results."""
    if not udp:
        return None
    summary = udp.get("summary", {})
    score = 100
    if summary.get("stun_ok", 0) == 0:
        score -= 50  # no generic UDP egress at all
    elif summary.get("stun_ok", 0) < summary.get("stun_total", 2):
        score -= 20
    quic = udp.get("quic") or {}
    if quic:
        answered = sum(1 for e in quic.values() if e.get("responded"))
        if answered == 0:
            score -= 50  # UDP/443 dead: QUIC transports cannot live here
        elif answered < len(quic):
            score -= 20  # partial: one endpoint answered, one timed out
    elif not summary.get("quic_responded"):
        score -= 50
    return max(0, min(100, score))


def score_stability(stability):
    """0-100 from measured path loss/jitter (v0.8.0).

    Loss dominates: 5% -> ~80, 15% -> ~40, 25% -> 0. Jitter over
    30 ms costs 10, over 80 ms costs 20. Median RTT is charged too
    (v0.8.1): >100 ms costs 10, >150 ms costs 25, >300 ms costs 40
    — a path answering in 1.5 s must never score 90 (field bug
    2026-12-14: loss 0%, median 1513 ms, stability 90).
    None when not measured.
    """
    summary = (stability or {}).get("summary") or {}
    loss = summary.get("loss_pct")
    if loss is None:
        return None
    score = 100 - 4 * loss
    jitter = summary.get("jitter_ms") or 0
    if jitter > 80:
        score -= 20
    elif jitter > 30:
        score -= 10
    median = summary.get("rtt_median_ms") or 0
    if median > 300:
        score -= 40
    elif median > 150:
        score -= 25
    elif median > 100:
        score -= 10
    return max(0, min(100, round(score)))


def compute(results):
    scores = {name: None for name in SUB_SCORES}
    if "dns" in results:
        scores["dns_health"] = score_dns(results["dns"])
    if "tls" in results:
        scores["tls_freedom"] = score_tls(results["tls"], results.get("web"))
    if "perf" in results:
        scores["real_throughput"] = score_perf(results["perf"], results.get("server"))
    if "udp" in results:
        scores["udp_liveness"] = score_udp(results["udp"])
    if "stability" in results:
        scores["stability"] = score_stability(results["stability"])
    return scores


def mode_label(results, scores):
    """Coarse classification of the connection, from what we measured."""
    dns = results.get("dns")
    tls = results.get("tls")
    perf = results.get("perf")
    control_dead = bool(dns) and not dns.get("canary", {}).get("control_ok", True)
    tls_dead = bool(tls) and not tls.get("summary", {}).get("allowed_ok", True)
    # Whitelist is a strong claim: when both planes were measured it
    # needs both dead. A single plane failing alone is filtering, not
    # an allowlist — one plane's hiccup must not cry wolf.
    if control_dead and tls_dead:
        return "whitelist-or-blackout"
    if control_dead and not tls:
        return "whitelist-or-blackout"
    if tls_dead and not dns:
        return "whitelist-or-blackout"
    if perf and perf.get("download", {}).get("stalled"):
        return "throttled"
    if control_dead:
        return "normal-filtered"
    if dns and dns.get("canary", {}).get("system_poisoned_domains"):
        return "normal-filtered"
    if tls:
        summary = tls.get("summary", {})
        if summary.get("blocked_reset", 0) + summary.get("blocked_timeout", 0) > 0:
            return "normal-filtered"
        if summary.get("blocked_ok", 0) > 0:
            return "lightly-filtered-or-open"
    if dns:
        return "lightly-filtered-or-open"
    return "unknown"

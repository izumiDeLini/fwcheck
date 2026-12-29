"""Human-readable summary of a profile (tier-1 output)."""

from . import ranking
from .i18n import text


def _transfer_text(name, t, byte_key):
    """One transfer in one phrase: speed, or the exact stall point."""
    if not t:
        return f"{name} n/a"
    if t.get("complete"):
        return f"{name} {t.get('mbps')} Mbps"
    if t.get("stalled"):
        point = t.get("stalled_after_bytes", t.get(byte_key))
        stage = t.get("stalled_stage")
        detail = f"{name} stalled after {point} B"
        if stage == "response":
            detail += " sent, no answer"
        elif t.get("time_to_first_byte_s") is None and stage == "body":
            detail += " (headers ok, no body byte arrived)"
        elif t.get("time_to_first_byte_s") is not None:
            detail += f" (first byte {t['time_to_first_byte_s']}s)"
        return detail
    if t.get("error"):
        return f"{name} error {t['error']}"
    return f"{name} {t.get('mbps')} Mbps"


def render_quick(profile, lang="en"):
    """Plain-language summary for the quick tier (ordinary user).

    Which sites open, which are blocked, one recommendation — no scores,
    no stage names. Anything missing is simply left out.
    """
    lines = [text(lang, "quick_title"), "=" * 40]
    web = profile["results"].get("web") or {}
    sites = web.get("sites", {})
    open_sites = [s for s, r in sites.items() if r["verdict"] == "reachable"]
    blocked = [(s, r["verdict"]) for s, r in sites.items() if r["verdict"] != "reachable"]
    lines.append(f"{text(lang, 'quick_open')}: " + (", ".join(open_sites) if open_sites else "none"))
    if blocked:
        lines.append(
            f"{text(lang, 'quick_blocked')}: "
            + ", ".join(f"{s} ({v})" for s, v in blocked)
        )
    # A site that completed TLS and then got a 403/451 was refused by
    # the site itself, not necessarily by the firewall — say so, but
    # keep the blocked_at_http verdict.
    refused = [
        f"{s} (HTTP {r['stages']['http']['status']})"
        for s, r in sites.items()
        if r["verdict"] == "blocked_at_http"
        and (r.get("stages") or {}).get("tls", {}).get("outcome") == "ok"
        and (r.get("stages") or {}).get("http", {}).get("status") in (403, 451)
    ]
    if refused:
        lines.append(text(lang, "quick_refused", sites=", ".join(refused)))
    dns = profile["results"].get("dns") or {}
    if (dns.get("canary") or {}).get("system_poisoned_domains"):
        lines.append(text(lang, "quick_dns_poisoned"))
    server = profile["results"].get("server")
    if server is not None:
        state = "reachable" if server.get("reachable") else "unreachable"
        lines.append(f"{text(lang, 'quick_server')}: {state}")
    udp = profile["results"].get("udp")
    if udp:
        s = udp.get("summary", {})
        lines.append(text(lang, "quick_udp", stun_ok=s.get("stun_ok", 0),
                          stun_total=s.get("stun_total", 0),
                          quic="yes" if s.get("quic_responded") else "no"))
    stability = profile["results"].get("stability")
    if stability and stability.get("summary"):
        s = stability["summary"]
        lines.append(text(lang, "quick_stability", loss=s.get("loss_pct"),
                          jitter=s.get("jitter_ms")))
    perf = profile["results"].get("perf") or {}
    frozen = (perf.get("download") or {}).get("freeze_after_bytes")
    if frozen:
        lines.append(text(lang, "quick_freeze",
                          kb=round(frozen / 1024)))
    expert = profile["results"].get("expert")
    if expert:
        staged = expert.get("staged") or {}
        lines.append(
            "Expert staged probe: died_at={} steps_completed={} "
            "suspected_packet_limit={} ({})".format(
                staged.get("died_at"), staged.get("steps_completed"),
                staged.get("suspected_packet_limit"),
                staged.get("explanation")))
        lines.append("Counting: " + str(staged.get("counting")))
    if profile.get("methods"):
        lines.append("")
        lines.append(ranking.render_method_details(profile["methods"]))
    recipes = profile.get("recipes") or {}
    recs = recipes.get("recommendations") or []
    if recs:
        first = recs[0]
        lines.append("")
        lines.append(
            f"{text(lang, 'quick_recipe')}: {first['id']} — {first['reasons'][0]}"
        )
        core = ranking.core_line(profile)
        if core:
            lines.append(core)
    return "\n".join(lines)


def render(profile, lang="en"):
    scores = profile["scores"]
    lines = [text(lang, "report_title"), "=" * 40]
    lines.append(f"{text(lang, 'mode_label')}: {profile['mode']}")
    label_keys = {
        "dns_health": "score_dns",
        "tls_freedom": "score_tls",
        "real_throughput": "score_perf",
        "udp_liveness": "score_udp",
        "stability": "score_stability",
    }
    for name, score in scores.items():
        if score is None:
            continue
        label = text(lang, label_keys.get(name, name))
        lines.append(f"{label}: {score}/100")
    dns = profile["results"].get("dns")
    if dns:
        canary = dns["canary"]
        if canary["system_poisoned_domains"]:
            lines.append("DNS poisoning detected: " + ", ".join(canary["system_poisoned_domains"]))
        doh = [k for k, v in dns["doh"].items() if v.get("ok")]
        dot = [k for k, v in dns["dot"].items() if v.get("ok")]
        lines.append(f"DoH reachable: {', '.join(doh) if doh else 'none'}")
        lines.append(f"DoT reachable: {', '.join(dot) if dot else 'none'}")
    tls = profile["results"].get("tls")
    if tls:
        s = tls["summary"]
        lines.append(
            "SNI matrix: blocked names ok={} reset={} timeout={}; random={} none={}".format(
                s["blocked_ok"], s["blocked_reset"], s["blocked_timeout"],
                s["random_outcome"], s["none_outcome"],
            )
        )
    perf = profile["results"].get("perf")
    if perf:
        d, u = perf["download"], perf["upload"]
        lines.append(
            "Download: {} Mbps (complete={}, max gap {}s); Upload: {} Mbps "
            "(short test, capped — not your full bandwidth)".format(
                d["mbps"], d["complete"], d["max_gap_s"], u["mbps"]
            )
        )
    udp = profile["results"].get("udp")
    if udp:
        s = udp["summary"]
        lines.append(
            "UDP: STUN ok={}/{}; QUIC response={}".format(
                s["stun_ok"], s["stun_total"], "yes" if s["quic_responded"] else "no"
            )
        )
    stability = profile["results"].get("stability")
    if stability and stability.get("summary"):
        s = stability["summary"]
        lines.append(
            "Packet loss (path to {}): {}% lost ({}/{} replies), "
            "jitter {} ms, RTT median {} ms p95 {} ms".format(
                stability.get("target"), s.get("loss_pct"),
                s.get("received"), s.get("sent"), s.get("jitter_ms"),
                s.get("rtt_median_ms"), s.get("rtt_p95_ms")))
    web = profile["results"].get("web")
    if web:
        parts = []
        for site, result in web["sites"].items():
            detail = result["verdict"]
            http = result["stages"].get("http", {})
            if http.get("status") is not None:
                detail += f" (HTTP {http['status']})"
            elif result["stages"].get("tls", {}).get("error"):
                detail += f" ({result['stages']['tls']['error']})"
            parts.append(f"{site}: {detail}")
        lines.append("Web: " + "; ".join(parts))
    server = profile["results"].get("server")
    if server:
        if server.get("reachable"):
            d = server.get("download") or {}
            u = server.get("upload") or {}
            tls = server.get("tls") or {}
            parts = [
                f"page {server.get('page_status')}",
                _transfer_text("download", d, "received_bytes"),
                _transfer_text("upload", u, "sent_bytes"),
            ]
            if tls.get("tls_version"):
                parts.append(f"TLS {tls['tls_version']} {tls.get('cipher') or ''}".strip())
            lines.append("Control server: reachable (" + ", ".join(parts)
                         + "; short test, capped — not your full bandwidth)")
        else:
            lines.append(f"Control server: unreachable ({server.get('error') or 'no answer'})")
    if profile.get("server_enabled") is False:
        lines.append("Control server: OFF — own internet only")
    path = profile["results"].get("path")
    if path:
        v6 = path.get("ipv6") or {}
        lu = path.get("large_udp") or {}
        reachable = v6.get("reachable")
        if reachable is None and v6.get("available"):
            reachable = bool(v6.get("udp_dns_ok") or v6.get("tcp_ok"))
        lines.append(
            f"IPv6: os_support={v6.get('os_support', v6.get('available'))} "
            f"reachable={reachable} udp_dns={v6.get('udp_dns_ok')} "
            f"tcp={v6.get('tcp_ok')}; large UDP hint: {lu.get('hint')} "
            f"(reply {lu.get('reply_bytes')} B, not an MTU measurement)")
    dns_c = (profile["results"].get("dns") or {}).get("fastest_clean_resolver")
    if dns_c:
        lines.append(f"Fastest clean DNS resolver: {dns_c}")
    services = profile["results"].get("services")
    if services:
        s = services.get("summary", {})
        parts = [
            f"registries {s.get('registries_reachable')}/{s.get('registries_total')} reachable",
            f"dev {s.get('dev_reachable')}/{s.get('dev_total')} reachable",
            f"SSH {'ok' if s.get('ssh_ok') else 'blocked'}",
            f"git {'ok' if s.get('git_ok') else 'blocked'}",
            "SMTP " + ("ok" if s.get("smtp_ok") else "blocked")
            + (", STARTTLS advertised" if s.get("smtp_starttls") else ""),
        ]
        lines.append("Services: " + "; ".join(parts))
    expert = profile["results"].get("expert")
    if expert:
        staged = expert.get("staged") or {}
        lines.append(
            "Expert staged probe: died_at={} steps_completed={} "
            "suspected_packet_limit={} ({})".format(
                staged.get("died_at"), staged.get("steps_completed"),
                staged.get("suspected_packet_limit"),
                staged.get("explanation")))
        lines.append("Counting: " + str(staged.get("counting")))
    if profile.get("methods"):
        lines.append("")
        lines.append(ranking.render_method_details(profile["methods"]))
    recipes = profile.get("recipes")
    if recipes:
        lines.append("")
        lines.append("Recommended for this network:")
        for rec in recipes["recommendations"][:3]:
            lines.append(f"  - {rec['id']} ({rec['confidence']}): {rec['reasons'][0]}")
        for adv in recipes["advisories"]:
            lines.append(f"  ! {adv}")
        core = ranking.core_line(profile)
        if core:
            lines.append(core)
    return "\n".join(lines)

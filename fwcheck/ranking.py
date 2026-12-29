"""Method ranking: the last profile -> connection methods, best to worst.

Each method gets a 0-100 score computed from the measurements in the
profile — never guessed. A method whose evidence group did not run
scores None and is shown as "not measured", never as a number.

Layout (split for maintainability, behaviour unchanged):
- method_scores.py — the per-method scoring formulas, documented in
  its module docstring and in docs/tests-reference.md;
- ranking.py (this module) — the METHODS table, rank_methods, the
  expert per-protocol log and the ranking view;
- cores.py — which core (Xray / sing-box / either / app) runs the
  top methods.
Every name that used to live here is still importable from here.
"""

import re

from .cores import _CORE_TAG, recommend_core  # noqa: F401
from .method_scores import (  # noqa: F401
    _amneziawg_score, _clamp, _dns_tunnel_score, _hysteria2_score,
    _icmp_tunnel_score, _ikev2_score, _loss_penalty, _mieru_score,
    _mkcp_score, _openvpn_score, _plain_proxy_score, _plain_tls_score,
    _quic_family_score, _quic_state, _reality_score, _shadowsocks_score,
    _ssh_score, _tcp_frac, _tls_evidence, _tuic_score, _wireguard_score,
    _ws_cdn_score,
)


# Verdict words for a score.
def verdict_for(score):
    if score is None:
        return "not measured"
    if score >= 85:
        return "excellent"
    if score >= 65:
        return "good"
    if score >= 40:
        return "fair"
    return "poor"


# (id, label, scorer, note, (loss pts per loss-%, cap), core[, deep_only])
# core: "xray" / "sing-box" / "both" / "app" (app-specific, neither core)
# Order is the display order for ties.
METHODS = [
    ("vless-reality-grpc", "VLESS + REALITY (gRPC)", _reality_score,
     "Xray core; transports share REALITY evidence; order by field experience", (0.2, 10), "xray"),
    ("vless-reality-xhttp", "VLESS + REALITY (XHTTP)", _reality_score,
     "Xray core; transports share REALITY evidence; order by field experience", (0.2, 10), "xray"),
    ("vless-reality-tcp", "VLESS + REALITY (TCP)", _reality_score,
     "both cores (no mlkem encryption in sing-box); shared REALITY evidence", (0.2, 10), "both"),
    ("shadowsocks", "Shadowsocks 2022", _shadowsocks_score,
     "both cores; handshake not measured; capped at 80", (0.3, 12), "both"),
    ("shadowtls", "ShadowTLS", _plain_tls_score(55, 65),
     "sing-box core; real-site TLS camouflage; handshake not measured; capped at 65", (0.2, 10), "sing-box"),
    ("vless-ws-cdn", "VLESS + WS + CDN", _ws_cdn_score,
     "both cores; WS upgrade not measured; capped at 50", (0.2, 10), "both"),
    ("amneziawg", "AmneziaWG", _amneziawg_score,
     "app-specific (Throne/Amnezia, not v2rayNG); obfuscated WG; capped at 50", (0.5, 20), "app"),
    ("hysteria2", "Hysteria2", _hysteria2_score,
     "sing-box core; QUIC reply is not a handshake; capped at 50", (0.5, 20), "sing-box"),
    ("naiveproxy", "NaiveProxy (HTTP/2)", _plain_tls_score(45, 60),
     "sing-box core (special build); real Chrome TLS stack; SNI exposed; capped at 60", (0.2, 10), "sing-box"),
    ("tuic", "TUIC", _tuic_score,
     "sing-box core; QUIC reply is not a handshake; capped at 45", (0.5, 20), "sing-box"),
    ("vless-tls-tcp", "VLESS + TLS (TCP)", _plain_tls_score(40, 60),
     "both cores; real SNI exposed to SNI filtering; capped at 60", (0.2, 10), "both"),
    ("vless-tls-grpc", "VLESS + TLS (gRPC)", _plain_tls_score(40, 60),
     "both cores; real SNI exposed to SNI filtering; capped at 60", (0.2, 10), "both"),
    ("vless-tls-xhttp", "VLESS + TLS (XHTTP)", _plain_tls_score(40, 60),
     "Xray core; real SNI exposed to SNI filtering; capped at 60", (0.2, 10), "xray"),
    ("trojan-tls", "Trojan + TLS", _plain_tls_score(40, 60),
     "both cores; real SNI exposed to SNI filtering; capped at 60", (0.2, 10), "both"),
    ("anytls", "AnyTLS", _plain_tls_score(40, 55),
     "sing-box core; TLS-based, SNI exposed; capped at 55", (0.2, 10), "sing-box"),
    ("vless-tls-ws", "VLESS + TLS (WS, direct)", _plain_tls_score(35, 55),
     "both cores; WS upgrade + SNI both exposed; capped at 55", (0.2, 10), "both"),
    ("vless-tls-httpupgrade", "VLESS + TLS (HTTPUpgrade)", _plain_tls_score(35, 55),
     "both cores; HTTP/1.1 upgrade, SNI exposed; capped at 55", (0.2, 10), "both"),
    ("wireguard", "WireGuard", _wireguard_score,
     "both cores; STUN only proves generic UDP; handshake identifiable; capped at 40", (0.5, 20), "both"),
    ("vmess-ws-tls", "VMess + WS + TLS", _plain_tls_score(35, 50, dead=15),
     "both cores; legacy, detectable patterns; SNI exposed; capped at 50", (0.2, 10), "both"),
    ("vless-mkcp", "VLESS + mKCP (UDP)", _mkcp_score,
     "Xray core; distinctive UDP shape; generic-UDP evidence only; capped at 35", (0.5, 20), "xray"),
    ("plain-proxy", "SOCKS5 / HTTP proxy", _plain_proxy_score,
     "both cores; plain, no encryption/camouflage; last resort; capped at 30", (0.2, 10), "both"),
    # --- v0.10.0 completeness rows (21 -> 34) ---
    ("ssh-tunnel", "SSH tunnel", _ssh_score,
     "sing-box core; SSH banner measured in deep, else TCP egress; capped at 50", (0.2, 10), "sing-box"),
    ("snell", "Snell", _plain_tls_score(45, 55),
     "sing-box core; TLS-family evidence; handshake not measured; capped at 55", (0.2, 10), "sing-box"),
    ("openconnect", "OpenConnect", _plain_tls_score(40, 55),
     "sing-box core (endpoint); TLS/DTLS, SNI exposed; capped at 55", (0.2, 10), "sing-box"),
    ("naiveproxy-h3", "NaiveProxy (HTTP/3)", _quic_family_score(40),
     "sing-box core (special build); QUIC evidence only; capped at 40", (0.5, 20), "sing-box"),
    ("v2ray-quic", "VLESS/VMess + QUIC transport", _quic_family_score(40),
     "sing-box core; QUIC evidence only; capped at 40", (0.5, 20), "sing-box"),
    ("v2ray-http", "VLESS/VMess + HTTP transport", _plain_tls_score(35, 50),
     "sing-box core; HTTP/2 transport, SNI exposed; capped at 50", (0.2, 10), "sing-box"),
    ("mieru", "Mieru", _mieru_score,
     "app-specific; encrypted, no fixed header; egress evidence only; capped at 40", (0.3, 12), "app"),
    ("openvpn", "OpenVPN", _openvpn_score,
     "sing-box core (endpoint); identifiable handshake; generic UDP/TCP only; capped at 35", (0.5, 20), "sing-box"),
    # Deep-only: emergency / niche / experimental rows.
    ("masque", "MASQUE (experimental)", _quic_family_score(40),
     "both cores (beta/newer); QUIC evidence only; capped at 40; deep-only", (0.5, 20), "both", True),
    ("xdrive", "XDrive (experimental)", _quic_family_score(40),
     "Xray core (newer); VLESS-only; UDP evidence only; capped at 40; deep-only", (0.5, 20), "xray", True),
    ("ikev2", "IKEv2", _ikev2_score,
     "sing-box core (beta endpoint); identifiable, often blocked; capped at 30; deep-only", (0.5, 20), "sing-box", True),
    ("dns-tunnel", "DNS tunnel (emergency)", _dns_tunnel_score,
     "app-specific; very slow, text-only last resort; channel evidence; capped at 25; deep-only", (0.2, 10), "app", True),
    ("icmp-tunnel", "ICMP tunnel (emergency)", _icmp_tunnel_score,
     "app-specific; very slow last resort; echo evidence only; capped at 20; deep-only", (0.5, 20), "app", True),
]


DEEP_ONLY_IDS = {m[0] for m in METHODS if len(m) > 6 and m[6]}


def _is_deep(profile):
    return profile.get("tier") in ("full", "deep") or bool(
        profile.get("results", {}).get("expert"))


def rank_methods(profile, include_deep_only=None):
    """Ranked method rows: scored first (best to worst), unmeasured last.

    Each row: {id, label, score (0-100 or None), core, verdict, note,
    deep_only}. Emergency/niche rows are deep-only (v0.10.0): hidden
    from quick rankings unless include_deep_only=True."""
    if include_deep_only is None:
        include_deep_only = _is_deep(profile)
    rows = []
    for method in METHODS:
        mid, label, scorer, note, (per_pct, cap), core = method[:6]
        deep_only = len(method) > 6 and bool(method[6])
        if deep_only and not include_deep_only:
            continue
        score = scorer(profile)
        penalty = _loss_penalty(profile, per_pct, cap) if score is not None else 0
        if score is not None:
            score = _clamp(score - penalty)
        rows.append({
            "id": mid, "label": label, "score": score, "core": core,
            "verdict": verdict_for(score), "note": note,
            "deep_only": deep_only, "_loss_penalty": penalty,
            "_raw_score": None if score is None else score + penalty,
        })
    scored = [r for r in rows if r["score"] is not None]
    unmeasured = [r for r in rows if r["score"] is None]
    scored.sort(key=lambda r: -r["score"])  # stable: ties keep METHODS order
    return scored + unmeasured


def _evidence(profile):
    """Measured facts behind the scores, for the expert log."""
    results = profile.get("results", {})
    ev = {}
    tls_ev = _tls_evidence(profile)
    if tls_ev is not None:
        ev["tls_handshake_completed"] = tls_ev[0]
        ev["sni_filtering_measured"] = tls_ev[1]
    frac = _tcp_frac(profile)
    if frac is not None:
        ev["tcp_egress_fraction"] = round(frac, 3)
    state = _quic_state(profile)
    if state is not None:
        ev["quic_responded"] = state[0]
        ev["quic_all_endpoints"] = state[1]
        ev["stun_ok"] = state[2]
    services = (results.get("services") or {}).get("summary") or {}
    if "ssh_ok" in services:
        ev["ssh_banner_ok"] = services["ssh_ok"]
    expert = results.get("expert") or {}
    if expert:
        staged = expert.get("staged") or {}
        ev["staged_died_at"] = staged.get("died_at")
        ev["staged_steps_completed"] = staged.get("steps_completed")
        ev["suspected_packet_limit"] = staged.get("suspected_packet_limit")
        ev["dns_tunnel_channel_ok"] = (expert.get("dns_tunnel") or {}).get("ok")
        ev["icmp_echo_ok"] = (expert.get("icmp") or {}).get("ok")
    summary = ((results.get("stability") or {}).get("summary") or {})
    if summary.get("loss_pct") is not None:
        ev["path_loss_pct"] = summary["loss_pct"]
        ev["path_jitter_ms"] = summary.get("jitter_ms")
    dns = results.get("dns") or {}
    poisoned = (dns.get("canary") or {}).get("system_poisoned_domains")
    if poisoned is not None:
        ev["dns_poisoned_domains"] = poisoned
    return ev


def _cap_of(note, raw):
    m = re.search(r"capped at (\d+)", note)
    if m:
        return int(m.group(1))
    return raw  # e.g. REALITY: formula maximum is the cap


def method_details(profile, include_deep_only=None):
    """Expert per-protocol log rows (v0.10.0).

    Every method: status (works/partial/blocked/not measured),
    score, raw score before loss penalty, cap applied and why
    (the note), sub-scores (measured components), and the shared
    evidence snapshot. Stored in the JSON profile as "methods" so
    a specialist reading the log sees exactly what was measured,
    what limited each score, and where connections died."""
    ev = _evidence(profile)
    rows = rank_methods(profile, include_deep_only=include_deep_only)
    details = []
    for row in rows:
        score = row["score"]
        if score is None:
            status = "not measured"
            reason = "evidence group for this method did not run"
        elif score >= 65:
            status, reason = "works", "measured evidence supports it"
        elif score >= 20:
            status = "partial"
            reason = ("some measured evidence, limited by cap/filtering; "
                      "see evidence + cap_reason")
        elif not row["_raw_score"]:
            status = "blocked"
            reason = "measured evidence shows this path failing"
        else:
            # A low score is not proof of blocking: packet loss can pull
            # a method with real evidence (STUN or QUIC answered) below
            # 20 (field run 2026-12-27, QUIC answered yet "blocked 14").
            status = "partial"
            reason = ("weak measured evidence"
                      + (f", lowered {row['_loss_penalty']} by packet loss"
                         if row["_loss_penalty"] else "")
                      + "; a low score is not proof of blocking")
        details.append({
            "id": row["id"], "label": row["label"], "core": row["core"],
            "deep_only": row["deep_only"], "status": status,
            "score": score, "verdict": row["verdict"],
            "raw_score_before_loss_penalty": row["_raw_score"],
            "loss_penalty": row["_loss_penalty"],
            "cap": _cap_of(row["note"], row["_raw_score"]),
            "cap_reason": row["note"],
            "reason": reason,
            "sub_scores": {
                "tcp_egress": (round(100 * ev["tcp_egress_fraction"])
                               if "tcp_egress_fraction" in ev else None),
                "tls": (100 if ev.get("tls_handshake_completed") else
                        0 if "tls_handshake_completed" in ev else None),
                "udp_stun": (ev.get("stun_ok") * 50
                             if "stun_ok" in ev else None),
                "quic": (100 if ev.get("quic_all_endpoints") else
                         60 if ev.get("quic_responded") else
                         0 if "quic_responded" in ev else None),
                "stability_loss_penalty": row["_loss_penalty"],
            },
            "evidence": ev,
        })
    return details


def render_method_details(details):
    """Human expert section: one block per protocol."""
    lines = ["Expert per-protocol log", "-" * 40]
    for d in details:
        score = f"{d['score']}/100" if d["score"] is not None else "—"
        lines.append(f"{d['label']} [{d['core']}]: {d['status']} {score} "
                     f"(cap {d['cap']}, loss penalty {d['loss_penalty']})")
        lines.append(f"  why: {d['reason']}; {d['cap_reason']}")
        subs = ", ".join(f"{k}={v}" for k, v in d["sub_scores"].items()
                         if v is not None)
        if subs:
            lines.append(f"  sub-scores: {subs}")
    return "\n".join(lines)


def _bar(score, width=16):
    if score is None:
        return "░" * width
    filled = round(score / 100 * width)
    return "█" * filled + "░" * (width - filled)


def render_ranking(rows):
    """The monitoring view: block bars, scores, verdicts."""
    lines = ["Connection methods — ranked by your last test", ""]
    # Column width follows the longest label: a fixed width let the two
    # longest method names ("VLESS/VMess + HTTP/QUIC transport") push
    # their bars out of alignment (field report 2026-12-24).
    label_width = max((len(row["label"]) for row in rows), default=26)
    for row in rows:
        score = row["score"]
        pct = f"{score}%" if score is not None else "—"
        tag = _CORE_TAG.get(row.get("core", "both"), "[both]")
        lines.append(
            f"  {row['label']:<{label_width}} {tag:<10} [{_bar(score)}] {pct:>4}  {row['verdict']}"
        )
    best = next((r for r in rows if r["score"] is not None), None)
    if best:
        lines.append("")
        lines.append(f"Best for you: {best['label']}")
        rec = recommend_core(rows)
        if rec:
            lines.append(f"{rec['line']} — {rec['reason']}")
    return "\n".join(lines)


def core_line(profile):
    """One-line core recommendation for reports; None if unmeasured."""
    rec = profile.get("core") or recommend_core(rank_methods(profile))
    if not rec:
        return None
    return f"{rec['line']} — {rec['reason']}"

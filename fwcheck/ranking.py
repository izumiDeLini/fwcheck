"""Method ranking: the last profile -> connection methods, best to worst.

Each method gets a 0-100 score computed from the measurements in the
profile — never guessed. The formulas are documented here and in
docs/tests-reference.md; a method whose evidence group did not run
scores None and is shown as "not measured", never as a number.

Formulas (all clamped to 0-100):
- VLESS + REALITY (gRPC / XHTTP / TCP): the measured-REALITY score —
  90 when an allowed name completes TLS anywhere in the profile
  (SNI probes or the web group's TLS stages) and the camouflage is
  viable, 60 when blocking is measured and the random SNI is
  actively reset too (unfamiliar names punished), 75 when the
  random probe merely timed out and no web-group handshake
  completed to corroborate (a timeout is inconclusive — packet
  loss or a path hiccup, not filtering evidence; v0.7.7), 20 when
  no TLS handshake completed anywhere. A random-probe timeout
  never tanks the score when allowed handshakes complete in the
  web group: one weak probe must not outweigh many completed
  handshakes (field run 2026-12-14: random timed out once, five+
  sites completed TLS, old formula scored 60 and crowned
  Shadowsocks best on a network where gRPC+REALITY is best). A stalled
  download is NOT charged here — neither the perf download nor the
  control-server download (v0.7.1, v0.7.4): a stall is network-level
  throttling, which hits every transport equally and so cannot rank
  one transport below another; it stays visible in the mode
  ("throttled"), the throughput score, and the report, where it
  belongs. It deliberately does NOT use the raw TLS-freedom number:
  the quick tier runs one allowed probe only, and a single reset
  there used to tank the score to 16 even though five sites had
  completed TLS in the same profile (v0.7.1). The three transports
  share the camouflage evidence, so they share the score; their order
  (gRPC, XHTTP, TCP) is field experience from Iran (Dec 2026), not a
  measurement in this profile.
- Hysteria2: QUIC answered on every probed endpoint + both STUN
  servers -> 50, capped; QUIC answered on some endpoints + both
  STUN servers -> 40; QUIC only -> 30; STUN only -> 15; neither
  -> 0. Needs the UDP group. The cap is deliberate (v0.7.5): a
  QUIC version-negotiation reply from a famous anycast IP (1.1.1.1)
  is not a Hysteria2 handshake to an arbitrary server — DPI can
  allow generic QUIC to known IPs while strangling real QUIC
  tunnels (field evidence, Iran, Dec 2026: QUIC answered, yet
  Hysteria2 gave no ping on UDP 443 or 8443). Like WireGuard, the
  handshake itself was not measured, so the score never claims
  more than the evidence supports.
- WireGuard: both STUN servers -> 40, capped; one STUN server -> 25;
  none -> 0. Needs the UDP group. The cap is lower than Hysteria2's
  (v0.7.6): STUN replies prove only generic UDP egress to famous
  servers — no WireGuard-shaped packet was sent, and plain
  WireGuard's handshake is identifiable to DPI. Weaker evidence
  than a QUIC reply must not score higher than Hysteria2's cap.
- Shadowsocks 2022: TCP egress (fraction of web sites whose TCP stage
  connected), raised to at least 0.9 when the control server answered
  on its non-standard port (that is measured custom-port TCP egress
  to an arbitrary host), weighted 85%, plus UDP liveness (STUN
  fraction) at 15% — UDP relay is optional for Shadowsocks, which
  works TCP-only, so a half-dead STUN result must not drag a working
  method down (v0.7.6). Capped at 80: the Shadowsocks handshake
  itself was not measured. Needs the web, UDP, or server group.
- Packet loss (v0.8.0, only when the stability group ran; old
  profiles without it score exactly as before): measured path loss
  is charged per method by loss sensitivity — UDP methods
  (Hysteria2, WireGuard) lose 0.5 pt per loss-% (cap -20) plus 5
  when jitter > 50 ms, because lost packets are lost data there;
  Shadowsocks (TCP+optional UDP) 0.3 pt/% (cap -12); TCP methods
  (REALITY, WS+CDN) 0.2 pt/% (cap -10) — TCP retransmits, so loss
  hurts but does not kill. Loss is path loss to the probe endpoint
  (1.1.1.1:53/udp), labelled as such.
- VLESS + WS + CDN: download complete and a TLS handshake completed
  somewhere (SNI probes or web group) -> 50, capped; download
  complete only -> 40; incomplete -> 25. The cap is deliberate
  (v0.7.6): a completed download plus a TLS control handshake does
  not prove a WebSocket upgrade to a CDN-fronted endpoint survives
  SNI/DPI filtering — field evidence (Iran, Dec 2026) is that TLS
  WebSocket transports are strangled there, yet the old formula
  scored this 70 "good", above Shadowsocks. A stalled download is
  NOT charged beyond the incomplete step (v0.7.4): throttling hits
  every transport equally. Needs the perf group.
- All other current transports/protocols (v0.8.1, the maintainer: "not
  limited to these few; maybe others suit some user"). Same honesty
  principle: each row claims only measured evidence, capped, with
  the supporting core named in its note (Xray / sing-box / both /
  app-specific) — groundwork for the core-recommendation phase.
  Plain-TLS family (VLESS+TLS TCP/gRPC/XHTTP/WS/HTTPUpgrade,
  Trojan+TLS, VMess+WS+TLS, AnyTLS, NaiveProxy): scored from the
  TLS/SNI evidence — when SNI filtering is measured these score
  35-45 (their real SNI is exposed; field truth: TLS transports
  strangled from Iran), when no filtering is measured and TLS
  completes 55-65, when no TLS completes anywhere 15-20. Never
  above REALITY on a filtered profile. ShadowTLS (real-site TLS
  camouflage, sing-box): 55 filtered / 65 open, capped — the
  handshake itself unmeasured. TUIC: QUIC evidence like Hysteria2,
  capped 45. AmneziaWG: STUN evidence + obfuscation, capped 50
  (both STUN 50, one 35) — field-proven from Iran for the maintainer but
  app support is limited (Throne/Amnezia apps, not v2rayNG/sing-box
  core), and UDP evidence is partial, so never above REALITY.
  VLESS+mKCP: UDP evidence, capped 35 — distinctive UDP shape.
  SOCKS5/HTTP proxy (plain, last resort): TCP egress fraction,
  capped 30 — no encryption/camouflage measured or claimed.
"""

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


def _clamp(score):
    return max(0, min(100, score))


def _reality_score(profile):
    """How well would a camouflaged REALITY handshake work here?

    Evidence is gathered across groups, not from the TLS-freedom
    number alone: an allowed name completing TLS in the web group is
    the same fact as an allowed SNI probe completing, and a single
    reset allowed probe must not outweigh five completed handshakes.
    """
    results = profile.get("results", {})
    tls = results.get("tls")
    web = results.get("web")
    if not tls and not web:
        return None
    summary = (tls or {}).get("summary", {})
    sites = (web or {}).get("sites", {})
    web_tls_ok = sum(
        1 for s in sites.values()
        if (s.get("stages") or {}).get("tls", {}).get("outcome") == "ok")
    web_blocked_tls = sum(
        1 for s in sites.values() if s.get("verdict") == "blocked_at_tls")
    allowed_ok = bool(summary.get("allowed_ok")) or web_tls_ok > 0
    blocked_evidence = (
        summary.get("blocked_reset", 0) + summary.get("blocked_timeout", 0) > 0
        or web_blocked_tls > 0)
    random_outcome = summary.get("random_outcome")
    if not allowed_ok:
        score = 20  # no handshake completed anywhere: camouflage cannot work
    elif blocked_evidence and random_outcome == "reset":
        # Only an active reset proves unfamiliar names are punished.
        # A timeout is inconclusive (loss/path hiccup to the probe
        # IP) and must not outweigh completed handshakes (v0.7.7).
        score = 60
    elif (blocked_evidence and random_outcome not in (None, "ok")
          and web_tls_ok == 0):
        # Random probe inconclusive and nothing in the web group
        # corroborates: middle score, neither viable nor punished.
        score = 75
    else:
        score = 90  # handshakes complete; camouflage is viable
    # No penalty for a stalled download — neither the perf download
    # (v0.7.4) nor the control-server download (v0.7.1): a stall is
    # network-level throttling, which hits every transport equally
    # and so cannot rank one transport below another. The stall stays
    # visible in the mode ("throttled"), the throughput score, and
    # the report, where it belongs.
    return _clamp(score)


def _hysteria2_score(profile):
    udp = profile.get("results", {}).get("udp")
    if not udp:
        return None
    summary = udp.get("summary", {})
    stun = summary.get("stun_ok", 0)
    quic = udp.get("quic") or {}
    if quic:
        # Per-endpoint detail: full marks only when every probed
        # endpoint answered. The field profiles answer on 1.1.1.1
        # and time out on 8.8.8.8 — that is partial, not full.
        answered = sum(1 for e in quic.values() if e.get("responded"))
        quic_full = 0 < answered == len(quic)
        quic_any = answered > 0
    else:
        # Summary-only data: the summary says whether any endpoint
        # answered, so it cannot distinguish full from partial.
        quic_full = bool(summary.get("quic_responded"))
        quic_any = quic_full
    # Capped at 50 (v0.7.5): a QUIC version-negotiation reply from
    # a famous anycast IP is not a Hysteria2 handshake to an
    # arbitrary server. Field evidence (Iran, Dec 2026): QUIC
    # answered on 1.1.1.1 while real Hysteria2 gave no ping on UDP
    # 443 or 8443 — DPI can allow generic QUIC to known IPs while
    # strangling real QUIC tunnels. Same philosophy as WireGuard's
    # cap: the handshake was not measured.
    if quic_full and stun >= 2:
        return 50
    if quic_any and stun >= 2:
        return 40
    if quic_any:
        return 30
    if stun >= 1:
        return 15
    return 0


def _wireguard_score(profile):
    udp = profile.get("results", {}).get("udp")
    if not udp:
        return None
    stun = udp.get("summary", {}).get("stun_ok", 0)
    # Capped at 40 (v0.7.6), below Hysteria2's 50: STUN replies prove
    # only generic UDP egress to famous servers. No WireGuard-shaped
    # packet was sent and the plain handshake is DPI-identifiable,
    # so this evidence is weaker than a QUIC reply and must not
    # outscore it.
    if stun >= 2:
        return 40
    if stun == 1:
        return 25
    return 0


def _shadowsocks_score(profile):
    results = profile.get("results", {})
    web, udp = results.get("web"), results.get("udp")
    server = results.get("server") or {}
    if not web and not udp and not server:
        return None
    tcp_frac = None
    if web:
        sites = web.get("sites", {})
        if sites:
            ok = sum(
                1
                for r in sites.values()
                if r.get("stages", {}).get("tcp", {}).get("outcome") == "ok"
            )
            tcp_frac = ok / len(sites)
    if server.get("reachable"):
        # The control server answered on its non-standard port
        # (8443 by default): custom-port TCP egress to an arbitrary
        # host is measured, not inferred from port-443 site connects.
        tcp_frac = max(tcp_frac or 0.0, 0.9)
    udp_frac = None
    if udp:
        summary = udp.get("summary", {})
        total = summary.get("stun_total") or 0
        udp_frac = (summary.get("stun_ok", 0) / total) if total else 0.0
    if tcp_frac is None:
        return round(80 * udp_frac)
    if udp_frac is None:
        return round(80 * tcp_frac)
    # TCP carries the method; UDP relay is optional (v0.7.6). The old
    # 70/30 split let a half-dead STUN result drag a field-proven
    # method to 60 while unproven WS+CDN scored 70.
    return round(80 * (0.85 * tcp_frac + 0.15 * udp_frac))


def _ws_cdn_score(profile):
    perf = profile.get("results", {}).get("perf")
    if not perf:
        return None
    down = perf.get("download") or {}
    results = profile.get("results", {})
    tls = results.get("tls") or {}
    sites = (results.get("web") or {}).get("sites", {})
    # TLS evidence from anywhere, like REALITY: the quick tier's one
    # allowed probe can reset while web sites complete TLS.
    tls_ok = bool((tls.get("summary") or {}).get("allowed_ok")) or any(
        (s.get("stages") or {}).get("tls", {}).get("outcome") == "ok"
        for s in sites.values())
    # Capped at 50 (v0.7.6): download + TLS control does not prove a
    # WebSocket upgrade to a CDN-fronted endpoint survives SNI/DPI
    # filtering. Field evidence (Iran, Dec 2026): TLS WebSocket
    # transports are strangled there.
    if down.get("complete") and tls_ok:
        return 50
    if down.get("complete"):
        return 40
    return 25


def _tls_evidence(profile):
    """(tls_ok, filtering) from SNI probes + web group; None if neither ran."""
    results = profile.get("results", {})
    tls, web = results.get("tls"), results.get("web")
    if not tls and not web:
        return None
    summary = (tls or {}).get("summary", {})
    sites = (web or {}).get("sites", {})
    web_tls_ok = any(
        (x.get("stages") or {}).get("tls", {}).get("outcome") == "ok"
        for x in sites.values())
    tls_ok = bool(summary.get("allowed_ok")) or web_tls_ok
    filtering = (
        summary.get("blocked_reset", 0) + summary.get("blocked_timeout", 0) > 0
        or any(x.get("verdict") == "blocked_at_tls" for x in sites.values()))
    return tls_ok, filtering


def _plain_tls_score(filtered, open_, dead=20):
    """Scorer factory for TLS-exposed methods (v0.8.1).

    Their real SNI crosses the filter: measured SNI filtering caps
    them low, an open TLS path scores moderately, dead TLS low.
    """
    def scorer(profile):
        ev = _tls_evidence(profile)
        if ev is None:
            return None
        tls_ok, filtering = ev
        if not tls_ok:
            return dead
        return filtered if filtering else open_
    return scorer


def _tuic_score(profile):
    udp = profile.get("results", {}).get("udp")
    if not udp:
        return None
    summary = udp.get("summary", {})
    stun = summary.get("stun_ok", 0)
    quic = udp.get("quic") or {}
    if quic:
        answered = sum(1 for e in quic.values() if e.get("responded"))
        quic_full = 0 < answered == len(quic)
        quic_any = answered > 0
    else:
        quic_full = bool(summary.get("quic_responded"))
        quic_any = quic_full
    # Capped at 45, just under Hysteria2: same QUIC evidence, same
    # caveat — a VN reply is not a TUIC handshake.
    if quic_full and stun >= 2:
        return 45
    if quic_any and stun >= 2:
        return 35
    if quic_any:
        return 25
    if stun >= 1:
        return 15
    return 0


def _amneziawg_score(profile):
    udp = profile.get("results", {}).get("udp")
    if not udp:
        return None
    stun = udp.get("summary", {}).get("stun_ok", 0)
    # Capped at 50: obfuscation removes plain WireGuard's DPI
    # signature (field-proven from Iran, Dec 2026), but no
    # AmneziaWG-shaped packet was sent and app support is limited.
    if stun >= 2:
        return 50
    if stun == 1:
        return 35
    return 0


def _mkcp_score(profile):
    udp = profile.get("results", {}).get("udp")
    if not udp:
        return None
    stun = udp.get("summary", {}).get("stun_ok", 0)
    # Capped at 35: generic UDP only, and mKCP's UDP shape is
    # distinctive to DPI even with header camouflage.
    if stun >= 2:
        return 35
    if stun == 1:
        return 20
    return 0


def _plain_proxy_score(profile):
    results = profile.get("results", {})
    web, server = results.get("web"), results.get("server") or {}
    if not web and not server:
        return None
    frac = None
    sites = (web or {}).get("sites", {})
    if sites:
        ok = sum(1 for r in sites.values()
                 if r.get("stages", {}).get("tcp", {}).get("outcome") == "ok")
        frac = ok / len(sites)
    if server.get("reachable"):
        frac = max(frac or 0.0, 0.9)
    if frac is None:
        return None
    # Capped at 30: plain proxy, no encryption or camouflage —
    # last resort only, and only TCP egress was measured.
    return round(30 * frac)


def _loss_penalty(profile, per_pct, cap):
    """Points charged for measured path loss; 0 when not measured."""
    summary = ((profile.get("results", {}).get("stability") or {})
               .get("summary") or {})
    loss = summary.get("loss_pct")
    if loss is None:
        return 0
    penalty = min(cap, round(per_pct * loss))
    if per_pct >= 0.5 and (summary.get("jitter_ms") or 0) > 50:
        penalty += 5  # UDP methods also suffer from jitter directly
    return penalty


# (id, label, scorer, note, (loss pts per loss-%, cap), core)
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
]


def rank_methods(profile):
    """Ranked method rows: scored first (best to worst), unmeasured last.

    Each row: {id, label, score (0-100 or None), core, verdict, note}.
    """
    rows = []
    for mid, label, scorer, note, (per_pct, cap), core in METHODS:
        score = scorer(profile)
        if score is not None:
            score = _clamp(score - _loss_penalty(profile, per_pct, cap))
        rows.append({
            "id": mid, "label": label, "score": score, "core": core,
            "verdict": verdict_for(score), "note": note,
        })
    scored = [r for r in rows if r["score"] is not None]
    unmeasured = [r for r in rows if r["score"] is None]
    scored.sort(key=lambda r: -r["score"])  # stable: ties keep METHODS order
    return scored + unmeasured


def _bar(score, width=16):
    if score is None:
        return "░" * width
    filled = round(score / 100 * width)
    return "█" * filled + "░" * (width - filled)


def render_ranking(rows):
    """The monitoring view: block bars, scores, verdicts."""
    lines = ["Connection methods — ranked by your last test", ""]
    for row in rows:
        score = row["score"]
        pct = f"{score}%" if score is not None else "—"
        tag = _CORE_TAG.get(row.get("core", "both"), "[both]")
        lines.append(
            f"  {row['label']:<26} {tag:<10} [{_bar(score)}] {pct:>4}  {row['verdict']}"
        )
    best = next((r for r in rows if r["score"] is not None), None)
    if best:
        lines.append("")
        lines.append(f"Best for you: {best['label']}")
        rec = recommend_core(rows)
        if rec:
            lines.append(f"{rec['line']} — {rec['reason']}")
    return "\n".join(lines)


# --- Core recommendation (roadmap phase 3, v0.8.3) -------------------
# Which core should the user run: Xray, sing-box, or either? Derived
# from the ranked methods, never guessed: the recommended core must
# be able to run the best method(s). Core facts (Project X / sing-box
# docs, studied 2026-12-14): Xray-only strengths are REALITY+XHTTP,
# VLESS encryption (mlkem768x25519plus — sing-box has no VLESS
# encryption field and no XHTTP transport), and mKCP. sing-box-only:
# Hysteria2, TUIC, ShadowTLS, AnyTLS, NaiveProxy. Both cores run
# VLESS+TCP/gRPC+REALITY (without mlkem), Shadowsocks 2022, Trojan,
# VMess, WS/HTTPUpgrade, WireGuard. AmneziaWG is app-specific
# (Throne/Amnezia apps), in neither core's mainstream clients.

_CORE_TAG = {"xray": "[Xray]", "sing-box": "[sing-box]",
             "both": "[both]", "app": "[app]"}


def recommend_core(rows):
    """Best core for this ranking: {core, line, reason, based_on}.

    Looks at the methods tied at the top score. If any of them needs
    Xray and none needs sing-box, Xray (and vice versa). If the top
    is shared by both cores, either works and the reason names the
    deciding factor. If the top method is app-specific
    (AmneziaWG), neither core is the answer — say so.
    Returns None when nothing was measured.
    """
    scored = [r for r in rows if r["score"] is not None]
    if not scored:
        return None
    top_score = scored[0]["score"]
    top = [r for r in scored if r["score"] == top_score]
    based_on = [r["id"] for r in top]
    labels = ", ".join(r["label"] for r in top[:3])
    cores = {r.get("core", "both") for r in top}
    if cores == {"app"}:
        return {"core": "app", "based_on": based_on,
                "line": "Best core for you: neither — use the app",
                "reason": f"your top method ({labels}) is app-specific "
                          "(Throne/Amnezia apps); Xray and sing-box "
                          "clients do not run it"}
    needs_xray = "xray" in cores
    needs_sing = "sing-box" in cores
    if needs_xray and not needs_sing:
        if any(r["id"].startswith("vless-reality") for r in top):
            reason = (f"your top methods ({labels}) need Xray's XHTTP "
                      "and VLESS encryption (mlkem); sing-box has "
                      "neither and cannot run them")
        else:
            reason = (f"your top method ({labels}) is Xray-only; "
                      "sing-box cannot run it")
        return {"core": "xray", "based_on": based_on,
                "line": "Best core for you: Xray", "reason": reason}
    if needs_sing and not needs_xray:
        return {"core": "sing-box", "based_on": based_on,
                "line": "Best core for you: sing-box",
                "reason": f"your top method ({labels}) is sing-box-only; "
                          "Xray does not implement it"}
    # Top method(s) run on both cores (or split across them).
    return {"core": "either", "based_on": based_on,
            "line": "Best core for you: either Xray or sing-box",
            "reason": f"your top method ({labels}) runs on both cores; "
                      "decide by what else you want — Xray for "
                      "REALITY+XHTTP and VLESS encryption, sing-box "
                      "for Hysteria2/TUIC/ShadowTLS"}


def core_line(profile):
    """One-line core recommendation for reports; None if unmeasured."""
    rec = profile.get("core") or recommend_core(rank_methods(profile))
    if not rec:
        return None
    return f"{rec['line']} — {rec['reason']}"

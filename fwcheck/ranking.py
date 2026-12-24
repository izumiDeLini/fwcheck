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
- v0.10.0 completeness (maintainer: every protocol, honestly):
  13 more rows -> 34. SSH tunnel (measured SSH banner in deep,
  else TCP egress; cap 50), Snell (plain-TLS family, cap 55),
  OpenVPN (generic UDP/TCP, identifiable handshake, cap 35),
  MASQUE + XDrive (experimental, QUIC/UDP evidence, cap 40),
  Mieru (app, TCP egress, cap 40), IKEv2 (STUN only, cap 30),
  OpenConnect (TLS family, cap 55), NaiveProxy HTTP/3 and
  V2Ray QUIC transport (QUIC evidence, cap 40), V2Ray HTTP
  transport (TLS family, cap 50), and the emergency-only rows
  DNS tunnel (cap 25) and ICMP tunnel (cap 20), scored from the
  deep expert group's channel probes. Emergency/niche rows
  (dns-tunnel, icmp-tunnel, ikev2, xdrive, masque) are deep-only:
  they never appear in a quick ranking.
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


def _tcp_frac(profile):
    results = profile.get("results", {})
    web, server = results.get("web"), results.get("server") or {}
    frac = None
    sites = (web or {}).get("sites", {})
    if sites:
        ok = sum(1 for r in sites.values()
                 if r.get("stages", {}).get("tcp", {}).get("outcome") == "ok")
        frac = ok / len(sites)
    if server.get("reachable"):
        frac = max(frac or 0.0, 0.9)
    return frac


def _quic_state(profile):
    """(any, full, stun) or None when UDP group did not run."""
    udp = profile.get("results", {}).get("udp")
    if not udp:
        return None
    summary = udp.get("summary", {})
    quic = udp.get("quic") or {}
    if quic:
        answered = sum(1 for e in quic.values() if e.get("responded"))
        return answered > 0, 0 < answered == len(quic), summary.get("stun_ok", 0)
    any_ = bool(summary.get("quic_responded"))
    return any_, any_, summary.get("stun_ok", 0)


def _ssh_score(profile):
    services = profile.get("results", {}).get("services") or {}
    summary = services.get("summary") or {}
    if "ssh_ok" in summary:
        # Measured: a real SSH banner crossed (deep services group).
        # Cap 50: banner != a working tunnel to an arbitrary host,
        # and SSH is identifiable to DPI.
        return 50 if summary["ssh_ok"] else 10
    frac = _tcp_frac(profile)
    if frac is None:
        return None
    return round(40 * frac)  # TCP egress only, SSH port unmeasured


def _openvpn_score(profile):
    state = _quic_state(profile)
    frac = _tcp_frac(profile)
    if state is None and frac is None:
        return None
    stun = state[2] if state else 0
    # Cap 35: generic UDP/TCP only; OpenVPN's handshake is
    # identifiable and commonly blocked outright.
    if stun >= 2:
        return 35
    if stun == 1:
        return 25
    if frac:
        return round(20 * frac)  # TCP mode fallback evidence
    return 0


def _quic_family_score(cap):
    """MASQUE / XDrive / NaiveProxy-H3 / V2Ray-QUIC scorer factory:
    QUIC-reply evidence only, capped, experimental where noted."""
    def scorer(profile):
        state = _quic_state(profile)
        if state is None:
            return None
        any_, full, stun = state
        if full and stun >= 2:
            return cap
        if any_ and stun >= 2:
            return round(cap * 0.8)
        if any_:
            return round(cap * 0.6)
        if stun >= 1:
            return round(cap * 0.35)
        return 0
    return scorer


def _mieru_score(profile):
    frac = _tcp_frac(profile)
    state = _quic_state(profile)
    if frac is None and state is None:
        return None
    # Cap 40: TCP/UDP egress only; no mieru handshake measured.
    tcp_part = 40 * (frac or 0)
    udp_part = 30 if (state and state[2] >= 2) else 0
    return round(max(tcp_part, udp_part))


def _ikev2_score(profile):
    state = _quic_state(profile)
    if state is None:
        return None
    # Cap 30: STUN proves generic UDP only; IKEv2's UDP 500/4500
    # handshake is identifiable and often blocked (deep-only row).
    return 30 if state[2] >= 2 else (18 if state[2] == 1 else 0)


def _dns_tunnel_score(profile):
    expert = profile.get("results", {}).get("expert") or {}
    probe = expert.get("dns_tunnel") or {}
    if "ok" in probe:
        # Cap 25: channel evidence only, emergency/slow by design.
        return 25 if probe["ok"] else 0
    dns = profile.get("results", {}).get("dns")
    if not dns:
        return None
    return 15  # DNS resolves; tunnel-shaped queries unmeasured


def _icmp_tunnel_score(profile):
    expert = profile.get("results", {}).get("expert") or {}
    probe = expert.get("icmp") or {}
    if probe.get("ok") is None and not probe:
        return None
    if probe.get("ok"):
        # Cap 20: echo replies only; payload carriage unmeasured.
        return 20
    if probe.get("ok") is False:
        return 0
    return None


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
    import re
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
        else:
            status = "blocked"
            reason = "measured evidence shows this path failing"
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

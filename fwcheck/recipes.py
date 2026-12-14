"""Recipe engine v1: profile -> per-network transport recommendations.

The golden rule: every recommendation cites the measurements it rests
on. Anything this profile did not measure is labelled `untested` or
`partial` — never silently assumed. The full decision table is
documented in docs/recipes.md.
"""


def _rec(rid, priority, confidence, reasons, params=None, notes=None):
    return {
        "id": rid,
        "priority": priority,
        "confidence": confidence,
        "reasons": reasons,
        "params": params or {},
        "notes": notes or [],
    }


def recommend(profile):
    results = profile.get("results", {})
    scores = profile.get("scores", {})
    mode = profile.get("mode")
    dns = results.get("dns", {})
    tls = results.get("tls", {})
    perf = results.get("perf", {})
    udp = results.get("udp", {})

    canary = dns.get("canary", {})
    poisoned = canary.get("system_poisoned_domains", [])
    doh_ok = any(v.get("ok") for v in dns.get("doh", {}).values())
    dot_ok = any(v.get("ok") for v in dns.get("dot", {}).values())

    tls_summary = tls.get("summary", {})
    blocked_bad = tls_summary.get("blocked_reset", 0) + tls_summary.get("blocked_timeout", 0)
    # Web-group evidence counts too: a site that connects TCP and then
    # fails TLS is the same filtering signature as a reset SNI probe,
    # and a site that completes TLS is an allowed name that works.
    # (v0.7.1: the quick tier runs one allowed probe only, and it reset
    # on the first field run — the web group was the only witness that
    # allowed handshakes still complete.)
    web = results.get("web", {})
    sites = web.get("sites", {})
    web_blocked_tls = sum(
        1 for s in sites.values() if s.get("verdict") == "blocked_at_tls")
    web_blocked = sum(
        1 for s in sites.values() if s.get("verdict") != "reachable")
    web_tls_ok_names = [
        name for name, s in sites.items()
        if (s.get("stages") or {}).get("tls", {}).get("outcome") == "ok"
    ]
    web_tls_ok = len(web_tls_ok_names)
    sni_filtered = blocked_bad > 0 or web_blocked_tls > 0
    tls_path_ok = bool(tls_summary.get("allowed_ok")) or web_tls_ok > 0
    # Any measured filtering — SNI resets, web blocking, or poisoned
    # DNS — is a filtering signature. The "no filtering signature"
    # fallback below must never fire when one of these was measured.
    filtering_measured = sni_filtered or web_blocked > 0 or bool(poisoned)
    winning_sni = [
        name
        for name, p in tls.get("probes", {}).items()
        if p.get("kind") == "allowed" and p.get("outcome") == "ok"
    ]

    udp_summary = udp.get("summary", {})
    quic_alive = bool(udp_summary.get("quic_responded"))
    stun_ok = udp_summary.get("stun_ok", 0)

    down = perf.get("download", {})
    stalled = bool(down.get("stalled"))
    up_mbps = perf.get("upload", {}).get("mbps")

    recs = []
    advisories = []

    if mode == "whitelist-or-blackout":
        recs.append(
            _rec(
                "dns-tunnel",
                1,
                "untested",
                ["allowlist/outage mode: ordinary transports are not expected to work"],
                notes=["emergency channel only; validate before relying on it"],
            )
        )
        advisories.append(
            "Allowlist-grade filtering detected. All other recommendations are untested on this network."
        )

    if sni_filtered and tls_path_ok:
        reasons = []
        if blocked_bad > 0:
            reasons.append(
                f"SNI filtering measured: {blocked_bad} blocked name(s) reset/dropped at a reachable IP"
            )
        if web_blocked_tls > 0:
            if web_tls_ok > 0:
                reasons.append(
                    f"{web_blocked_tls} site(s) blocked at TLS in the web check "
                    f"while {web_tls_ok} allowed name(s) completed TLS there"
                )
            else:
                reasons.append(
                    f"{web_blocked_tls} site(s) blocked at TLS in the web check"
                )
        reasons.append(
            "allowed names complete TLS handshakes, so a camouflaged handshake can pass"
        )
        candidates = list(winning_sni)
        for name in web_tls_ok_names:
            if name not in candidates:
                candidates.append(name)
        recs.append(
            _rec(
                "vless-reality",
                1 if mode != "whitelist-or-blackout" else 3,
                "measured",
                reasons,
                params={
                    "camouflage_sni_candidates": candidates,
                    "transports": ["grpc", "xhttp", "tcp"],
                },
            )
        )

    if quic_alive:
        recs.append(
            _rec(
                "hysteria2",
                2,
                # Partial, not measured (v0.7.5): a QUIC
                # version-negotiation reply from a famous anycast IP
                # is not a Hysteria2 handshake to an arbitrary
                # server; DPI can allow the former while strangling
                # the latter (field evidence, Iran, Dec 2026).
                "partial",
                [
                    "QUIC version negotiation answered on UDP/443",
                    f"STUN replies from {stun_ok} server(s): generic UDP egress is alive",
                ],
                notes=["a real Hysteria2 handshake was not measured; spot-check first"],
            )
        )
        recs.append(
            _rec(
                "tuic",
                3,
                "partial",
                ["QUIC version negotiation answered on UDP/443 (sing-box core)"],
                notes=["a real TUIC handshake was not measured; spot-check first"],
            )
        )
        recs.append(
            _rec(
                "amneziawg",
                3,
                "partial",
                [f"STUN replies from {stun_ok} server(s): generic UDP egress is alive; obfuscation hides the WireGuard signature"],
                notes=["app support is limited (Throne/Amnezia apps, not v2rayNG); handshake not measured; spot-check first"],
            )
        )
        recs.append(
            _rec(
                "wireguard",
                3,
                "partial",
                ["UDP egress measured alive (STUN + QUIC)"],
                notes=["handshake survival on this network was not measured; spot-check first"],
            )
        )

    if sni_filtered and tls_path_ok:
        recs.append(
            _rec(
                "shadowtls",
                3,
                "partial",
                ["allowed names complete TLS, so a real-site TLS camouflage handshake can pass (sing-box core)"],
                notes=["a real ShadowTLS handshake was not measured; spot-check first"],
            )
        )

    if tls_path_ok and down.get("complete") and not stalled and mode != "whitelist-or-blackout":
        # Partial, never measured (v0.7.6): a completed download and
        # TLS handshakes do not prove a WebSocket upgrade to a
        # CDN-fronted endpoint survives SNI/DPI filtering. Require
        # the download to have actually run and completed — the old
        # condition fired even when perf never ran.
        recs.append(
            _rec(
                "vless-ws-cdn",
                4,
                "partial",
                ["TLS handshakes complete and the staged download finished, so CDN-fronted paths are not ruled out"],
                notes=["a real WebSocket upgrade was not measured; spot-check first",
                       "fallback role; direct-IP transports measured stronger on filtered networks"],
            )
        )

    stability = (results.get("stability") or {}).get("summary") or {}
    loss = stability.get("loss_pct")
    if loss is not None and loss > 15:
        advisories.append(
            f"Severe packet loss measured on the probe path ({loss}% to "
            "1.1.1.1:53/udp): expect drops and stutter on every transport; "
            "TCP methods cope best, UDP methods suffer most."
        )
    elif loss is not None and loss > 5:
        advisories.append(
            f"Packet loss measured on the probe path ({loss}% to "
            "1.1.1.1:53/udp): calls and games will stutter; prefer "
            "TCP-based transports."
        )
    median_rtt = stability.get("rtt_median_ms")
    if median_rtt is not None and median_rtt > 300:
        advisories.append(
            f"Very high path latency measured (median {median_rtt} ms to "
            "1.1.1.1:53/udp): everything will feel slow even without loss; "
            "games and calls will suffer most."
        )
    if stalled:
        advisories.append(
            "Stall/throttling measured on real flows: CDN-fronted paths are risky here; prefer direct-IP transports."
        )
    # Only claim encrypted DNS is unreachable when it was probed:
    # the quick tier skips DoH/DoT (v0.7.6).
    encrypted_dns_measured = bool(dns.get("doh") or dns.get("dot"))
    if poisoned and encrypted_dns_measured and not doh_ok and not dot_ok:
        advisories.append(
            "DNS is poisoned on-path and encrypted DNS is unreachable directly: changing resolvers will not help; resolve names inside the tunnel."
        )
    if up_mbps is not None and up_mbps < 0.5:
        advisories.append(
            f"Upload is thin ({up_mbps} Mbps in the short capped test): expect slow sends and fragile calls; prefer low-overhead transports."
        )
    if not recs and filtering_measured and tls_path_ok:
        # Filtering was measured, the TLS path works, but no group
        # produced transport-specific evidence (e.g. DNS poisoning
        # alone, or web blocking with no SNI probe). A camouflaged
        # tunnel is still the best-supported answer; say so, and say
        # it is only partial.
        reasons = []
        if web_blocked > 0:
            reasons.append(f"{web_blocked} site(s) blocked in the web check")
        if poisoned:
            reasons.append(
                "DNS answers are poisoned on-path; a tunnel that resolves "
                "names inside it bypasses the poisoned resolver"
            )
        if not reasons:
            reasons.append("filtering was measured on this network")
        recs.append(
            _rec(
                "vless-reality",
                1,
                "partial",
                reasons,
                params={"transports": ["grpc", "xhttp", "tcp"]},
                notes=["run the full scan for a firmer verdict"],
            )
        )
    if not recs and filtering_measured and not tls_path_ok:
        # Filtering was measured but no TLS handshake completed
        # anywhere, so no transport was measured working. Do not
        # pretend otherwise.
        recs.append(
            _rec(
                "vless-reality",
                1,
                "untested",
                [
                    "filtering was measured but no TLS handshake completed "
                    "anywhere, so no transport was measured working"
                ],
                params={"transports": ["grpc", "xhttp", "tcp"]},
                notes=["run the full scan for a firmer verdict"],
            )
        )
    if not recs:
        # Only reachable when no filtering signature was measured at
        # all — the reason must stay true by construction.
        recs.append(
            _rec(
                "most-transports",
                1,
                "partial",
                ["no filtering signature was measured by the groups that ran"],
                notes=["run the full scan for a firmer verdict"],
            )
        )

    recs.sort(key=lambda r: r["priority"])
    return {"recommendations": recs, "advisories": advisories}

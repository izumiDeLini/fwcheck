# Recipe engine (v1)

The recipe engine turns a profile into per-network transport
recommendations. Its golden rule:

> **Every recommendation cites the measurements it rests on. Anything
> the profile did not measure is labelled `untested` or `partial` —
> never silently assumed.**

## Output

```json
{
  "recommendations": [
    {"id": "vless-reality", "priority": 1, "confidence": "measured",
     "reasons": ["…the measured facts…"],
     "params": {"camouflage_sni_candidates": ["www.cloudflare.com"],
                "transports": ["grpc", "xhttp", "tcp"]},
     "notes": []}
  ],
  "advisories": ["…warnings derived from measurements…"]
}
```

Confidence levels: `measured` (the profile directly proves the path),
`partial` (supporting evidence, one link unproven), `untested` (a
reasoned fallback for extreme modes).

## Decision table (as implemented)

| Measured signal | Recommendation / advisory |
|---|---|
| Mode is whitelist-or-blackout | `dns-tunnel` first (untested, emergency); advisory that everything else is untested |
| Blocked SNIs reset/drop **and** an allowed SNI completes | `vless-reality` (measured); camouflage candidates = only the allowed names that *won* the matrix in this profile |
| Sites blocked at TLS in the web check **and** allowed names complete TLS there | `vless-reality` (measured); camouflage candidates also include the web names that completed TLS. The web group is the same filtering signature as a reset SNI probe — the quick tier runs one allowed probe only, so the web group is often the only witness that handshakes still complete |
| QUIC version-negotiation answered | `hysteria2` (partial — a QUIC reply from a famous anycast IP is not a Hysteria2 handshake; spot-check first); `tuic` (partial, sing-box); `amneziawg` (partial — app support limited, not v2rayNG); `wireguard` (partial — handshake survival unmeasured, spot-check first) |
| SNI filtering measured and allowed names complete TLS | `shadowtls` (partial, sing-box — real-site TLS camouflage; handshake unmeasured) |
| Median path RTT > 300 ms | Advisory: very high path latency; games/calls suffer most |
| TLS path OK, staged download actually completed | `vless-ws-cdn` as a fallback (partial — a real WebSocket upgrade was not measured; spot-check first) |
| Download stalled | Advisory: CDN-fronted paths are risky; prefer direct-IP transports; the CDN recommendation is withheld |
| DNS poisoned **and** DoH/DoT probed and both dead | Advisory: changing resolvers cannot help; resolve inside the tunnel |
| Upload < 0.5 Mbps | Advisory: thin upload; prefer low-overhead transports |
| Filtering measured (web blocking or DNS poisoning) but no transport-specific evidence | `vless-reality` (partial, or untested if no TLS handshake completed anywhere) + note to run the full scan |
| No filtering signature measured | `most-transports` (partial) + note to run the full scan |

## Field validation

The engine's first input was a real profile measured on a filtered
Iranian Wi-Fi network (archived with the project records). Its output:
`vless-reality` first with the single camouflage name that had actually
won the SNI matrix on that network, UDP transports enabled by the
measured QUIC liveness, and the resolver advisory — matching what is
independently known to work on that network.

## Core recommendation (v0.8.3)

After ranking, the top-scoring methods decide the core line:
Xray-only top (REALITY+XHTTP, VLESS encryption/mlkem, mKCP) →
Xray; sing-box-only top (Hysteria2, TUIC, ShadowTLS, AnyTLS,
NaiveProxy) → sing-box; shared top (Shadowsocks, Trojan, …) →
either, with the deciding factor named; AmneziaWG top → neither,
use the app. The recommended core can always run the best method.

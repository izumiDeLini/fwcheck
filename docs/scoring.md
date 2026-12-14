# Scoring

A profile carries **six sub-scores** (0–100) and a **mode label**.
A sub-score is computed only when its group ran; otherwise it is `null`.
A partial profile never pretends to be a full measurement.

| Sub-score | Fed by |
|---|---|
| `dns_health` | DNS group |
| `tls_freedom` | TLS/SNI group |
| `udp_liveness` | UDP/QUIC group |
| `real_throughput` | Performance group |
| `stability` | Packet loss / jitter group (v0.8.0) |
| `bypass_capability` | Advanced tier (planned) |

## DNS health — current rules

Start at 100, then:

- −15 per canary domain the **system** resolver answers with a poisoned
  (10.10.34.0/24) address;
- −10 per canary domain the system resolver fails to answer at all;
- −20 if even control domains fail (deep breakage or whitelist mode);
- −15 if **no** public resolver answers cleanly;
- −10 if DoH/DoT were probed and neither is reachable (the quick
  tier skips them — unmeasured is never scored as unreachable);
- clamped to 0–100.

## TLS freedom — current rules

Start at 100, then:

- −60 if no allowed SNI completes at the control IP and no web site
  completed TLS either (TLS itself is broken or the IP is blocked);
  −20 if handshakes complete in the web group (this control path
  failed, TLS did not);
- −48 × (fraction of blocked names reset or silently dropped) —
  proportional, so quick (2 blocked probes) and deep (4) score the
  same network the same way;
- −10 if the random nonexistent name is also punished (the filter is
  not a list, it is a default-deny for unfamiliar names);
- clamped to 0–100.

## Real throughput — current rules

Start at 100, then:

- −50 if the staged download does not complete (the flow died — the
  throttling signature);
- −15 if any inter-chunk gap exceeds 3 s;
- −20 if download throughput is under 1 Mbps (−10 under 5 Mbps);
- −30 if upload is under 0.1 Mbps (−15 under 0.5 Mbps, −10 under
  1 Mbps; −10 if the upload probe itself failed);
- −15 per control-server transfer (download/upload) that stalled
  mid-flow, when those ran — own-server stalls must not hide behind
  a clean third-party download;
- clamped to 0–100.

## UDP liveness — current rules

Start at 100, then:

- −50 if no STUN server answers (no generic UDP egress);
- −20 if only some STUN servers answer;
- −50 if no QUIC endpoint responds on UDP/443 (−20 if only some
  respond — partial QUIC is not full liveness);
- clamped to 0–100.

## Mode labels

| Label | Meaning |
|---|---|
| `normal-filtered` | Poisoning/blocking present, general internet works |
| `whitelist-or-blackout` | Even control domains fail: allowlist mode or outage |
| `lightly-filtered-or-open` | No poisoning observed on the canary set |
| `throttled` | The staged download stalled or died: flows are choked (checked after whitelist, before normal-filtered) |
| `unknown` | Not enough groups ran to classify |

Every profile is stamped with time, tool version and environment —
a score without its network and moment is meaningless, because these
firewalls differ per operator and change over time.

## Stability (packet loss / jitter) — current rules (v0.8.1)

From the stability group's sequential ping-pong probes to
1.1.1.1:53/udp (labelled as path loss to that endpoint, never as a
global claim): `100 − 4 × loss%` (5% → 80, 15% → 40, 25% → 0),
minus 10 when jitter > 30 ms, minus 20 when jitter > 80 ms, minus
median-RTT charge (>100 ms −10, >150 ms −25, >300 ms −40 — a
1.5 s path must never score 90; field bug 2026-12-14); clamped
0–100. `null` when the group did not run.

Method ranking also charges measured loss per method by sensitivity:
UDP methods (Hysteria2, WireGuard) −0.5 pt per loss-% (cap −20,
plus −5 when jitter > 50 ms); Shadowsocks −0.3 pt/% (cap −12);
TCP methods (REALITY, WS+CDN) −0.2 pt/% (cap −10), because TCP
retransmits. Profiles without the stability group score exactly as
before.

# Gaming check — ready to play?

Personal → **Gaming check** (menu 3), or `fwcheck.py --gaming`.
Run it *before* entering a match, on the connection as it is right
now: plain internet, or switch your gaming/VPN service on first and
then test. The answer is decisive, so a bad connection does not ruin
a match or earn a disconnect penalty (Dota 2 & co.).

## What it measures (~1–2 min, no root)

- 80 sequential ping-pong DNS/UDP probes to `1.1.1.1:53` (one in
  flight, 1 s timeout each — same honest probe as the stability
  group, larger sample).
- 10 TCP-connect timings to `1.1.1.1:443` as a sanity sample.
- Metrics: packet loss %, median RTT, p95 RTT, jitter, longest
  stall (consecutive lost probes), disconnect-risk estimate.

## Verdict thresholds

| Verdict | Condition |
|---|---|
| **READY — go play** | loss 0%, jitter < 20 ms, p95 < 150 ms, median < 100 ms, no lost probe |
| **DON'T QUEUE** | loss > 5%, or jitter > 80 ms, or a stall of 2+ lost probes in a row (~2 s+ silence), or p95 > 400 ms, or median > 250 ms, or nothing answered |
| **RISKY — playable, expect spikes** | everything in between |

Disconnect risk: `low` (READY, or RISKY from jitter only),
`moderate` (RISKY with real loss/a stall), `high` (DON'T QUEUE).

Calibration: a real Iran path measured 2026-12-14 — loss 0%,
jitter 64–71 ms, median ~51 ms, p95 ~221 ms — lands **RISKY**:
no disconnects, but visible lag spikes. That is the honest answer
for that connection; ranked would be a gamble, casual is the safe
test.

## Honesty

The check measures the path to the probe endpoint, **not the game
server itself**. A READY verdict means your connection is fit; the
game server can still be far or busy. The result is saved into the
profile JSON (`gaming` section) and shown in Last results.


v0.9.4: 160 primary probes + 80 second-target (8.8.8.8:53) corroboration + 20 TCP samples; thresholds unchanged; ~1-2 min.

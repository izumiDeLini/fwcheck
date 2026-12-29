# Architecture

```
            ┌─────────────┐      ┌──────────────┐
  user ───▶ │  menu / CLI │ ───▶ │ test groups  │ ── probes ──▶ the network
            └─────────────┘      └──────┬───────┘
                                        │ raw results
                                 ┌──────▼───────┐     ┌────────────────┐
                                 │   scoring    │ ──▶ │ profile (JSON) │ ──▶ recipe engine
                                 └──────────────┘     └────────────────┘        (phase 3)
                                        │
                                 diagnostic log (only via explicit --log)
```

## Principles

1. **The core is UI-independent.** The menu is one front-end; the same
   engine will power a future graphical app without changes.
2. **Tests are plugins.** A group is a module with `GROUP` + `run(ctx)`;
   it returns JSON-serialisable results and never raises. Adding a test
   must be an afternoon's work.
3. **Probes are end-to-end.** A path counts as working when a real
   exchange completes over it — never on a bare ping or an open port.
4. **Measurement is continuous, not a verdict.** Paths and transports
   have a five-state lifecycle (untested → checking → active / standby /
   rejected) with periodic re-tests of rejected entries; yesterday's
   failure must not bury today's recovery.
5. **Propose and clamp.** When profiles drive configuration, the client
   proposes and the server clamps values to safe ranges; the effective
   values are logged by both sides.
6. **Warm start.** The last good profile per network is cached, so the
   next run starts from evidence instead of from zero — and changes in
   the firewall become visible as diffs.

## The recipe engine (phase 3, design)

Profile → recipe mapping is a documented decision table, for example:
UDP alive → WireGuard/Hysteria2 with measured MTU and keepalive;
TLS free but UDP dead → REALITY with the SNI that won the matrix on
this operator; fragment profile won → XHTTP + finalmask with the
winning cut shape; only DNS passes → DNS tunnel with the measured
per-resolver name-length and rate limits. **No parameter is assumed:
every special setting in a generated config traces back to a
measurement in the user's own profile, or is labelled untested.**

## Module map (ranking and My protocols)

- `fwcheck/method_scores.py` — one scoring formula per connection
  method (the formulas are documented in its module docstring).
- `fwcheck/ranking.py` — the `METHODS` table, `rank_methods`, the
  expert per-protocol log (`method_details`) and the ranking view.
- `fwcheck/cores.py` — which core (Xray / sing-box / either / app)
  runs the top-ranked methods.
- `fwcheck/links.py` — config share-link parsing (vless, trojan,
  vmess, ss, hysteria2, tuic, wg/AmneziaWG, ...). Credentials are
  read only far enough to find host/port/SNI and are never returned.
- `fwcheck/myprotocols.py` — the probes and scoring for the user's own
  endpoints.

`ranking` and `myprotocols` re-export the names that moved out of
them, so existing imports keep working.

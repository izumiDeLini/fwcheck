# fwcheck

**Measure your own connection's firewall — from inside it.**

`fwcheck` is a small, dependency-free diagnostic tool that runs on *your*
machine, probes *your* internet connection, and tells you how it is being
filtered: whether your DNS is poisoned, whether encrypted DNS survives,
which filtering techniques your network uses, and — as the test battery
grows — which transports and circumvention settings can actually work
for you.

It was born on one of the most heavily filtered networks on earth, and it
is built on a simple principle:

> **A verdict about a connection is only valid when it is measured from
> inside that connection.**

Health checks run from outside a firewall — the way most "working
config" lists are produced — say nothing about what will work for you.

## Sample output

An excerpt of the diagnostic log from a real run, copied unchanged
from [examples/sample-run.log](examples/sample-run.log) (fwcheck 0.4.0,
written with `--log`; current versions also print a plain-language
summary and the ranked methods shown further down):

```
2026-12-06T21:25:04.674+01:00 [INFO] doh cloudflare: ok rtt=640.5ms answers=['172.66.147.243', '104.20.23.154']
2026-12-06T21:25:05.284+01:00 [INFO] dot 8.8.8.8 (dns.google): FAIL SSLError
2026-12-06T21:25:05.286+01:00 [INFO] tls sni='one.one.one.one': TLS_ERROR SSLError
2026-12-06T21:25:05.291+01:00 [INFO] tls sni=None: TLS_ERROR SSLError
2026-12-06T21:25:05.291+01:00 [INFO] tls summary: {'allowed_ok': False, 'blocked_ok': 0, 'blocked_reset': 0, 'blocked_timeout': 0, 'random_outcome': 'tls_error', 'none_outcome': 'tls_error'}
2026-12-06T21:25:06.422+01:00 [INFO] perf download: {'requested_bytes': 2000000, 'received_bytes': 2000000, 'complete': True, 'duration_s': 1.13, 'mbps': 14.159, 'max_gap_s': 0.08, 'stalled': False, 'per_second_bytes': [1638400, 361600], 'error': None}
2026-12-06T21:25:06.977+01:00 [INFO] stun stun.cloudflare.com(198.18.174.119): FAIL PermissionError
2026-12-06T21:25:06.977+01:00 [INFO] quic 8.8.8.8: FAIL PermissionError
2026-12-06T21:25:06.977+01:00 [INFO] udp summary: {'stun_ok': 0, 'stun_total': 2, 'quic_responded': False, 'quic_vn_confirmed': False}
2026-12-06T21:25:06.978+01:00 [INFO] scan done mode=whitelist-or-blackout scores={'dns_health': 25, 'tls_freedom': 40, 'udp_liveness': 0, 'real_throughput': 100, 'bypass_capability': None}
```

Every number is a measurement from that run. Where the operating
system refused a probe (`PermissionError` above, on the UDP probes),
the log says so and the result is recorded as failed, never guessed.

## Features

- **No installation.** One Python file tree, standard library only.
  Clone it and run it — Linux, macOS, Windows, Termux.
- **Interactive menu** in the style of classic server panels, plus a
  flag-driven mode for engineers and scripts. From the first
  screen — Personal (your own scans), Server (test this server's
  firewall), and Settings — and scan depths inside Personal:
  a ~1-minute quick scan for ordinary users, a deep scan for
  professionals, and a manual test for your own targets.
- **Two tiers of output**
  1. a short human-readable summary (default),
  2. one machine-readable **JSON profile** per run — the input for
     automatic, per-user config generation. (Scripts can still ask
     for a diagnostic log explicitly with `--log`.)
- **Honest scoring.** Five sub-scores (DNS health, TLS freedom, UDP
  liveness, real throughput, bypass capability) plus a connection-mode
  label — never a single made-up number. Groups that did not run stay
  visibly untested.
- **Privacy by design.** No account, no telemetry, no identity in the
  profile. Sharing results is always your explicit choice.

## Quick start

**Termux (Android)** — no root needed:

```bash
pkg install git python
git clone https://github.com/izumiDeLini/fwcheck.git
cd fwcheck
python fwcheck.py
```

**Linux / macOS:**

```bash
git clone https://github.com/izumiDeLini/fwcheck.git
cd fwcheck
python3 fwcheck.py
```

**Windows (CMD or PowerShell):**

```bat
git clone https://github.com/izumiDeLini/fwcheck.git
cd fwcheck
python fwcheck.py
```

If `python` is not recognised on Windows, use the Python launcher
instead: `py fwcheck.py`. On Linux/macOS you may run it with `sudo`
(`sudo python3 fwcheck.py`), and on Windows from a terminal opened as
Administrator, to unlock the advanced raw-packet tests. Without
admin/root, fwcheck still runs the basic battery and tells you exactly
which tests were skipped and why. (Tip: for the most complete test, run
as admin — the raw-packet tests will be included; standard tests still
run fully.)

**Download without git:** from v0.11.0 on, every release on the
[Releases page](https://github.com/izumiDeLini/fwcheck/releases) has
three files:

- `fwcheck.pyz` — the whole tool in one file. Run it with any Python
  3.9+: `python3 fwcheck.pyz` (Windows: `py fwcheck.pyz`), same menu
  and flags as `fwcheck.py`.
- `fwcheck-vX.Y.Z-source.zip` — the source tree; unzip and run
  `python3 fwcheck.py` inside it.
- `SHA256SUMS` — checksums of both. Verify before running:

```bash
sha256sum -c SHA256SUMS --ignore-missing          # Linux, Termux
shasum -a 256 -c SHA256SUMS --ignore-missing      # macOS
```

```powershell
Get-FileHash fwcheck.pyz -Algorithm SHA256        # Windows: compare with SHA256SUMS
```

Non-interactive use:

```bash
python3 fwcheck.py --quick --json profile.json --log run.log
python3 fwcheck.py --full
python3 fwcheck.py --watch 15                     # quick scan every 15 min, print only changes
python3 fwcheck.py --compare old.json new.json    # what changed between two saved runs
python3 fwcheck.py --suggest profile.json         # top methods + measured settings, copy-pastable
python3 fwcheck.py --version                      # installed version
```

## My server

If you run your own server, set it in Settings → My server. The
address is validated with a live `/health` check before it is saved,
then it joins every scan — so results read "my firewall + my server".
The server must run the measurement service in `server/` for the
server group to answer; Settings has a guide for that. Without a saved
server, scans run without control-server probes.

Settings also lets you choose the **log folder** result files go to
(example shown for your platform, e.g. `~/storage/shared/test` on Termux) and whether result files
**replace** the previous ones or **keep each run** beside them named
by date/time (`fwcheck-YYYYMMDD-HHMMSS.json`). During a scan a
progress bar fills group by group with check marks and elapsed time
(plain lines when piped). Speed numbers are a short capped test,
labelled as such — not your full bandwidth.

## Server mode — test this server's firewall

Run fwcheck on the server itself: main menu **2) Server** (or
`--server`). Egress, DNS cleanliness, listening ports, bindable VPN
ports, IPv4/IPv6 presence, stability and throughput sanity, ending
in a plain "this server can serve" verdict. Honest limit: bindable
is not reachable from the internet — inbound reachability needs an
external probe and stays labelled unmeasured. See
docs/server-mode.md.

## My protocols — deep test of your own endpoints

Personal → My protocols (or `--my-protocols`) sits beside Quick and
Deep scan. Paste your own config share links — links only
(`vless://…`, `ss://…`, `hysteria2://…`, `wg://…` AmneziaWG, or a
control-server URL `https://host:8443`); a typed `host:port` is
refused because it carries no SNI, so its TLS probe would fail for
a reason that says nothing about the server. Each endpoint gets a deep
per-protocol test: DNS, TCP/UDP reachability with latency/loss,
TLS/SNI staged probe recording where the connection dies, and a
sustained upload of at least 12 MB — a real HTTP upload/download
for a control-server endpoint, otherwise a sustained send to the
protocol port, honestly labelled *not protocol throughput* (no
protocol handshake is performed). Link credentials are used for
host/port/SNI only and never stored. Results carry the expert log:
status, reason/evidence, sub-scores, cap and why.

## Gaming check — ready to play?

Personal → Gaming check (or `--gaming`) answers one question before
you queue: is this connection fit for a match right now? About
1–2 minutes of loss/jitter/p95/stall measurement on the active
connection (plain internet, or your gaming service already on),
ending in a decisive verdict — **READY**, **RISKY** (playable,
expect spikes), or **DON'T QUEUE** (disconnect/penalty risk) — with
the numbers behind it. Thresholds and honesty notes:
[docs/gaming.md](docs/gaming.md).

## Last results — ranked methods

Personal → Last results reads the last profile and ranks connection
methods best to worst, each with a 0–100 score computed from real
measurements (unmeasured methods say "not measured", never a guessed
score), shown as block bars:

```
VLESS + REALITY (gRPC)     [Xray]     [██████████████░░]  90%  excellent
VLESS + REALITY (XHTTP)    [Xray]     [██████████████░░]  90%  excellent
VLESS + REALITY (TCP)      [both]     [██████████████░░]  90%  excellent
Shadowsocks 2022           [both]     [███████████░░░░░]  67%  good
ShadowTLS                  [sing-box] [█████████░░░░░░░]  55%  fair
VLESS + WS + CDN           [both]     [████████░░░░░░░░]  50%  fair
Hysteria2                  [sing-box] [█████░░░░░░░░░░░]  30%  poor

Best for you: VLESS + REALITY (gRPC)
Best core for you: Xray — your top methods need Xray's XHTTP and
VLESS encryption (mlkem); sing-box has neither and cannot run them
```
(34 methods ranked in total — every current transport/protocol, each
capped by what was actually measured and tagged with its core:
[Xray], [sing-box], [both], or [app]. The result also names the
best core for you, derived from your top methods: Xray for
REALITY+XHTTP / VLESS encryption, sing-box for
Hysteria2/TUIC/ShadowTLS, either when your top method runs on
both. Emergency/niche rows — DNS tunnel, ICMP tunnel, IKEv2, and
the experimental MASQUE and XDrive — appear only in deep scans,
never in quick results.)

## Expert log (deep scan)

The deep scan writes a per-protocol expert log into the JSON
profile (`methods`): for all 34 methods — status
(works/partial/blocked/not measured), score, cap applied and why,
sub-scores, loss penalty, and the measured evidence snapshot.
A staged probe records where a connection dies (DNS → TCP → TLS
handshake → first data → body reads), counting application steps
as a lower bound on packets, so packet-count DPI limits (e.g.
connections killed after ~6 packets) surface in the log with an
honest label of what was counted.

## How it works

1. **Probe** — small, bounded tests run against your system resolver,
   public resolvers, and known control endpoints (DNS comparison and
   poisoning detection, DoH/DoT reachability, an SNI reaction matrix,
   staged web connectivity, throughput/stall behaviour, UDP/QUIC
   liveness, measurements against your own server, if you configure one (Settings → My server; none is built in), and — in the
   advanced tier — fragmentation and desync profiles).
2. **Score** — raw results become five sub-scores and a mode label
   (`normal-filtered`, `throttled`, `whitelist-or-blackout`, …), stamped
   with network metadata. See [docs/scoring.md](docs/scoring.md).
3. **Recommend** — the profile feeds a *recipe engine*: per-user
   transport and parameter choices (REALITY SNI, XHTTP mode and padding,
   finalmask fragmentation profiles, WireGuard MTU/keepalive, DNS-tunnel
   parameters) that are *measured on your network*, never assumed.

Every test is a small independent module — see
[docs/tests-reference.md](docs/tests-reference.md) for exactly what each
probe sends and why, and [docs/architecture.md](docs/architecture.md) for
the design.

## Documentation

| Doc | What it covers |
|---|---|
| [docs/getting-started.md](docs/getting-started.md) | Running fwcheck, the menu, flags, output files |
| [docs/tests-reference.md](docs/tests-reference.md) | Every test: what it sends, what it proves |
| [docs/web-steps.md](docs/web-steps.md) | Staged web connectivity: verdicts and the blockpage rule |
| [docs/control-server.md](docs/control-server.md) | The control server: endpoints, caps, deployment |
| [docs/scoring.md](docs/scoring.md) | Sub-scores and mode labels, with the exact rules |
| [docs/profile-format.md](docs/profile-format.md) | The JSON profile schema (v1) |
| [docs/recipes.md](docs/recipes.md) | The recipe engine: profile → recommendations, decision table |
| [docs/architecture.md](docs/architecture.md) | Engine design, test lifecycle, the recipe engine |
| [docs/security.md](docs/security.md) | Safety model, what the tool never does |

## Roadmap

- **Phase 1** — core engine, menu, DNS group, scoring, profile/log output *(done in 0.1.0)*
- **Phase 2** — TLS/SNI matrix *(0.2.0)*, throughput/stall + upload and UDP/QUIC groups *(0.3.0)*; staged web connectivity *(0.5.0)*; control-server group *(0.6.0)*; precise stall-point measurement for the control server *(0.6.1)*; new menu structure + standalone polish: quick/deep/manual tiers, My server, ranked methods *(0.7.0)*
- **Phase 3** — the recipe engine: v1 recommendations *(0.4.0)*; core recommendation *(0.8.3)*; measured settings with `--suggest` *(0.11.0)*; generated ready-to-use configs next
- **Phase 4** — advanced tier: fake-SNI scan, fragment A/B + OOB profiles, fronting viability, DNS-tunnel feasibility
- **Phase 5** — public release polish: full bilingual docs, packaged builds (single-file `fwcheck.pyz` since 0.11.0), anonymised aggregate dataset for the research community

## Contributing

Contributions are welcome — new tests, new networks, translations.
Please read [CONTRIBUTING.md](CONTRIBUTING.md) first. Test modules are
deliberately small and independent so that adding one is an afternoon's
work, not an expedition.

## License

MIT — see [LICENSE](LICENSE). Use it, fork it, build services on it.
If it helps people reach the open internet, it is doing its job.

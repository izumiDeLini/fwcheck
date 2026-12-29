# Changelog

All notable changes are documented here. Format: Keep a Changelog;
versioning: Semantic Versioning.

## [Unreleased]

## [0.11.2] — 2026-12-29

### Added
- Gaming check now warns to turn your VPN off first: a VPN/TUN
  intercepts traffic locally, so the result would look perfect and
  be wrong.

## [0.11.1] — 2026-12-27

### Added
- `--version` prints the installed version (`fwcheck 0.11.1`).
- My protocols ends with a tip to add the server's control-server URL
  when no such entry was tested: raw-port uploads to a REALITY/TLS or
  Shadowsocks port stop early by design, and the control server carries
  a real HTTP upload and download.
- Speed test freeze detection: a download that gets its first bytes
  quickly, stays under 256 KB and then goes silent for 5 s or more is
  recorded as `freeze_after_bytes`. The quick summary says "Speed test
  froze after N KB", a cutoff on the path rather than slow bandwidth.
- My protocols results are also saved to `~/.fwcheck/my-protocols.json`,
  which later scans do not overwrite.

### Fixed
- The speed test's `max_gap_s` ignored the silence between the last
  byte and the timeout, so a 10 s freeze logged 0.0. It is counted now,
  so a frozen download also takes the long-gap penalty in
  `real_throughput` (a field profile drops from 20 to 5).
- The upload test reported 0 bytes whenever it failed; it now reports the
  bytes handed to the network before the failure.
- The quick tier probes both allowed TLS names. `one.one.one.one` is
  itself filtered on some networks (reset in 5 of 5 field runs), and a
  filtered control must not read as dead TLS.
- A method whose score fell below 20 was logged "blocked — measured
  evidence shows this path failing" even when its evidence worked: on a
  lossy path, QUIC answered yet the QUIC methods read "blocked 14"
  (field run 2026-12-27). Only a method with no passing evidence is
  blocked now; a low score with real evidence is partial, and the
  reason says how much packet loss lowered it.
- The quick summary's recipe line no longer also reads "Best for you":
  it is labelled "Recipe engine pick", so the ranking's "Best for you"
  is the only one, and the two can't contradict each other.
- `--compare` said "Stopped working" when a method only dropped from
  works to partial; it now says "No longer rated works" with the new
  state. A Gaming or Server section the new run did not measure is no
  longer shown as a change (`dont_queue → —`); a section new in the
  second run reads `not run → ...`.
- My protocols echoed the first 60 characters of a link it could not
  use, which showed its UUID or password on screen. It now shows only
  the scheme and length (`vless://… (412 chars)`).
- My protocols accepts a link wrapped in quotes (as pasted into a
  links file) and splits several links given on one line.
- My protocols failed every IPv6 link with "DNS failed (gaierror)":
  the host was resolved with IPv4-only `gethostbyname` and every probe
  socket was IPv4. IP literals are now used directly, names resolve
  IPv4 first then IPv6, and sockets follow the address family.
  When the device has no route for the address family (for example a
  provider without IPv6), the entry reads "not measured — this network
  has no IPv6 route", never blocked.
- A UDP endpoint that stayed silent was rated "blocked" beside a
  reason saying silence is inconclusive. Its status is now
  `inconclusive`.

## [0.11.0] — 2026-12-27

### CI
- CI runs once per change (pull requests and pushes to `main`) and
  cancels stale runs.
- macOS tests run on pushes to `main` and on demand only, as a
  non-blocking job: GitHub's hosted macOS runners often lacked capacity
  and their cancelled jobs failed whole PR runs.
- `actions/checkout` and `actions/setup-python` updated to v7 (Node.js
  24), clearing the Node.js 20 deprecation warning.

### Fixed
- HTTP measurement requests (DoH, speed test, control server) no
  longer go through an `HTTP_PROXY`/`HTTPS_PROXY` set in the
  environment. Through a proxy the verdict described the proxy, not
  your connection; on machines with a proxy set, three control-server
  tests also failed. The log notes when such a proxy is present.
- Config links with a mistyped port (`:99999`, `:abc`, `:-1`) crashed
  `--my-protocols` with a traceback; they are now listed as invalid.
  `:0` is refused instead of silently becoming 443.
- Links that broke the URL parser (unbalanced `[`, a bad bracketed
  IPv6 host, characters that change under Unicode normalisation), a
  vmess link whose JSON is not an object or whose host is not text,
  and an AmneziaWG conf with an `Endpoint` line lacking `=` no longer
  raise; vmess ports above 65535 are refused.
- Legacy Shadowsocks links (`ss://BASE64(method:password@host:port)`)
  used to store the whole base64 blob, password included, as the
  host. They are now decoded for host and port only.
- vless/trojan/tuic/ss links missing the `@` after the credential,
  and links whose credential contains an unescaped `/`, `?` or `#`,
  used to save (part of) the credential as the host. They are now
  refused; percent-encode such characters in the credential. A link
  without a credential whose query or name holds an `@` is still
  accepted when it gives a full `host:port` (dotted name or IP).
- The control-server URL for an IPv6 host is built with brackets; a
  malformed `sni`/`host` link parameter falls back to the host name.
- Server mode reported every in-use port as `error:OSError` on macOS
  and Windows (the code compared with Linux's errno 98).
- On Windows, a scan with piped or redirected output crashed with
  `UnicodeEncodeError` on the progress check marks; characters the
  console code page lacks are now replaced.

### Added
- `--redact`: masks IP addresses (well-known public resolvers stay
  readable), UUIDs and config-link credentials in the `--log` file,
  so a log can be attached to a public issue.
- `--compare OLD.json NEW.json`: concise diff of two saved profiles —
  mode, sub-scores, methods that started/stopped working or moved,
  core, My protocols, Gaming and Server verdicts.
- `--watch MINUTES`: repeat the quick scan every MINUTES until Ctrl+C,
  saving each run as a timestamped result file and printing only what
  changed since the previous run.
- `--suggest PROFILE.json`: top ranked methods, recommended core and
  the recipe engine's measured settings (such as the camouflage SNI
  candidates) from a saved profile, as copy-pastable `key = value`
  lines, without secrets or server details.
- Releases: pushing a `v*` tag builds `fwcheck.pyz` (single-file
  zipapp), a source zip and `SHA256SUMS`, and attaches them to the
  GitHub Release. README: "Download without git".
- CI also runs on Windows; macOS runs as a non-blocking job on pushes
  to `main` (see CI above).
- Fuzz/property tests for the config-link parsers
  (`tests/test_links_fuzz.py`).

### Changed
- Internal layout (no behaviour change): link parsing moved to
  `fwcheck/links.py`; the method scoring formulas to
  `fwcheck/method_scores.py` and the core recommendation to
  `fwcheck/cores.py`. `myprotocols` and `ranking` re-export the moved
  names, so existing imports keep working.
- i18n tables are read with `pkgutil`, so they load from inside the
  zipapp.

## [0.10.3] — 2026-12-24

### Fixed
- Merged profile sections (My protocols, Gaming check, Server
  mode) now carry their own `tested_at` timestamp, so a section
  added later no longer appears to date from the original scan's
  `created_at` (the profile's `updated_at` already refreshed).

### Changed
- My protocols is link-only: paste config share links (or a
  control-server URL). Typed host:port entries are refused and
  previously saved ones are dropped — they carry no SNI, so the
  TLS probe failed for a reason that said nothing about the
  server (field lesson 2026-12-24). AmneziaWG `wg://`/`vpn://` links are
  now understood (endpoint only; keys never stored).

## [0.10.2] — 2026-12-24

### Fixed
- Ranking table bars stay aligned for the longest method labels
  (column width now follows the longest label).
- A missing local certificate trust anchor ("unable to get local
  issuer certificate") is reported as inconclusive, not blocked:
  it is the local machine's certificate store, not the firewall.
  Other certificate failures still count as blocked at TLS.
- IPv6 reporting separates OS support from measured reachability,
  so a network with no IPv6 service no longer reads as "IPv6
  available" while every probe fails.

Field-verified 2026-12-24 on a direct connection from Iran:
REALITY transports ranked first (90), DNS poisoned on every
resolver with DoH/DoT unreachable, SNI filtering resetting blocked
names, UDP alive with zero loss.

## [0.10.1] — 2026-12-15

### Added
- My protocols mode beside Quick/Deep scan (Personal 3,
  `--my-protocols`): the user adds their own server endpoints
  (share links or host:port+protocol) and each gets a deep
  comprehensive test — DNS, TCP/UDP reachability with
  latency/loss, TLS/SNI staged probe recording where the
  connection dies, sustained upload of at least 12 MB (real HTTP
  upload/download for a control-server endpoint; sustained send
  to raw protocol ports, honestly labelled not protocol
  throughput), download where supported, and an expert log per
  protocol (status, reason/evidence, sub-scores, caps and why).
  Link credentials are parsed for host/port/SNI only and never
  stored; sanitized entries are saved for reuse. Gaming/Manual/
  Last results renumbered to 4/5/6.
- Control server 0.3.1: upload/download caps raised to 16 MB so
  the >=12 MB My-protocols transfer fits.

## [0.10.0] — 2026-12-15

### Added
- Ranking completeness: 21 -> 34 methods. New rows: SSH tunnel,
  Snell, OpenConnect, NaiveProxy (HTTP/3), VLESS/VMess + QUIC
  transport, VLESS/VMess + HTTP transport, Mieru, OpenVPN, and
  deep-only MASQUE (experimental), XDrive (experimental), IKEv2,
  DNS tunnel (emergency), ICMP tunnel (emergency). Every score
  still claims only measured evidence, capped, with the cap and
  its reason in the log.
- Emergency/niche methods appear only in deep scans, never quick.
- Expert per-protocol log in the JSON profile (`methods`) and the
  deep report: status, reason/evidence, sub-scores, caps/limits
  and why, loss penalty.
- Deep expert diagnostics group: staged connection probe
  (DNS -> TCP -> TLS -> first data -> body reads) recording the
  step where a connection dies, counting application steps as a
  lower bound on packets to surface packet-count DPI limits;
  DNS-tunnel channel probe; ICMP echo probe.

## [0.9.4] — 2026-12-14

### Changed
- No built-in default control server: the server group now runs only
  with a saved "My server" (Settings) or an explicit `--server-url`.
  Without one, scans measure only the user's own internet and say so.
  (Pre-release audit fix: public users must never probe a stranger's
  server by default.)
- Gaming check accuracy (the maintainer's question): 160 primary ping-pong
  probes to 1.1.1.1:53 (was 80) + 80 corroboration probes to a
  second target 8.8.8.8:53 + 20 TCP samples (was 10). Verdict
  thresholds unchanged; duration estimate now ~1-2 minutes.
- Deep scan completeness (duration not critical): stability
  60 -> 150 probes; Cloudflare transfer 2 MB/300 KB -> 10 MB/1 MB;
  control-server transfer 2 MB/300 KB -> 5 MB/1 MB (still capped,
  labelled not full bandwidth); TLS/SNI matrix 3 samples per name
  with majority outcome; DNS comparison across 5 public resolvers
  (+ system) with fastest-clean-resolver line; new deep-only
  "path" group: IPv6 reachability (UDP DNS + TCP to Cloudflare
  IPv6 anycast, not-measured when OS has no IPv6) and a large-UDP
  fragmentation hint (EDNS reply size; inconclusive when small —
  explicitly not an MTU measurement).

### Added
- Settings: My server on/off toggle (Settings 2, persisted as
  server_enabled, default on). Off = scans run only on the user's
  own internet, no control-server probes; state shown in Settings,
  in the scan header, and in the profile/report. Explicit
  --server-url still overrides.

## [0.9.3] — 2026-12-14

### Removed
- Commercial mode, entirely (the maintainer's decision after the real-server
  field test): a browser cannot probe raw VPN ports or measure the
  best protocol, so the customer link only proved reachability to
  the seller's server — not worth the complexity. Main menu is now
  1) Personal, 2) Server, 3) Settings. The seller register /
  customer-link / customer-results flows, `fwcheck/commercial.py`,
  the in-app setup guide, and docs/commercial.md are gone.
- Control server customer endpoints (`GET /c/<token>`,
  `POST /c/<token>/result`, `GET /seller/results`) and the
  commercial state files (`commercial.json`,
  `customer-results.json`, `--data-dir`): those routes now answer
  404. The measurement endpoints personal scans use (`/health`,
  `/`, `/dl`, `/up`, `/tls`) are unchanged; server version 0.3.0.

## [0.9.2] — 2026-12-14

### Fixed
- Every form can be cancelled: empty Enter or `0` at any form prompt
  (register service, customer-link address, remove service, results
  picker, manual-test domains, settings) returns to the menu and
  saves nothing. Where empty already means clear/default (My server,
  log folder, link address), empty keeps that meaning and `0` backs
  out without changing anything. Prompts say so.
- Ctrl+C / EOF never shows a traceback: mid-form it returns to the
  menu, at a submenu it goes back to the main menu, and at the main
  menu it exits with a friendly "Bye.".

## [0.9.1] — 2026-12-14

### Added
- Commercial setup guide inside the app (Commercial menu
  **1) Setup guide — start here**, other options renumbered 2–6):
  step-by-step plain-English setup — what commercial mode is and
  real-server deployment (always-on systemd
  unit with copyable example, `--cert`/`--key`/`--data-dir`, firewall
  port 8443, HTTPS requirement), then register → customer link with
  the public base URL → results. Privacy and honest browser limits
  recapped. The Commercial menu hint now points at the guide.
- `FWCHECK_STATE_DIR` environment variable for the menu state folder,
  so the seller menu and the control server can be pointed at one
  shared state folder in real deployments (mismatched folders were a
  silent failure: links that do not work, results that never appear).
- docs/commercial.md aligned with the in-app guide (deployment section
  now the full systemd walkthrough).

## [0.9.0] — 2026-12-14

### Added
- Commercial mode, end to end (main menu 3 replaces the placeholder):
  the seller registers services (name, host/IP, protocols with ports),
  creates an unguessable token customer link, and views received
  customer results ranked best server first, then protocols on it.
  State shared with the control server in `~/.fwcheck`
  (`commercial.json`, `customer-results.json`).
- Control server customer page `GET /c/<token>`: one self-contained
  HTML page, no external assets, one big Test button. Browser checks
  are fetch/WebSocket reachability+timing per service endpoint plus a
  capped download sanity; the result JSON is posted back to
  `POST /c/<token>/result` and stored for the seller;
  `GET /seller/results` (seller-key header) lists them.
- Honest browser limits, stated on the page and in docs/commercial.md:
  a browser cannot test UDP, DNS, or the VPN handshake — UDP-family
  protocols are listed not measured, TCP endpoints get a relative
  ranking capped at 70. Privacy stated plainly: result sent to the
  seller's server, which sees the request IP; no identity collected.
- `server/fwcheck-server.py --http-localhost`: dev-only plain HTTP on
  127.0.0.1 for local testing without a certificate, clearly
  labelled; `--data-dir` for the commercial state dir.

## [0.8.7] — 2026-12-14

### Changed
- One result file per run: the JSON profile alone is enough
  (the maintainer's call — two files per run was clutter). Menu flows
  (quick/deep/gaming/server/manual) no longer ask "Export the
  full diagnostic log?" and never create a `.log`; the JSON is
  saved per Settings log folder + replace/timestamped mode, and
  the last-profile pointer still updates. Scripts that explicitly
  pass `--log PATH` still get the diagnostic log, unchanged.

## [0.8.6] — 2026-12-14

### Fixed
- Settings log-folder example is now platform-aware: Termux/Android
  shows `~/storage/shared/test`, Windows a Documents path,
  macOS/Linux `~/Documents/fwcheck` (field bug: the Termux path was
  shown on every platform).
- Keep-each-run result pair naming: the `.json` profile and `.log`
  diagnostic of one scan now share one timestamp/base name,
  captured once at scan start (field bug: same scan produced
  `fwcheck-…-180300.log` and `fwcheck-…-180335.json`).

## [0.8.5] — 2026-12-14

### Added
- Clean terminal UI (roadmap phase 5): during a scan a progress bar
  fills group by group (`✓ dns [████░░░░] 1/7 3.2s`), check mark and
  elapsed time per group, bar shrinks on narrow Termux terminals,
  plain lines with no escape codes when output is piped/logged.
  Server-mode and result rendering tidied: no raw Python dict/list
  reprs, aligned labelled lines, consistent headers/dividers.
  Stdlib only.
- Settings: log folder (where result files go from now on; example
  shown, folder created and checked writable, persisted in
  `~/.fwcheck/config.json`) and result-file mode — replace the
  previous files, or keep each run beside them named by date/time
  (`fwcheck-YYYYMMDD-HHMMSS.json` / `.log`). The last-profile
  pointer always updates so Last results keeps working. Settings
  menu shows current values; Guide moved to option 4.

### Fixed
- Server-mode verdict wording (field bug on the maintainer's server): the
  verdict claimed "a bindable TCP/UDP port measured" when every
  bind result was in_use/denied. It now states the exact measured
  states — ports free to bind, already serving (in use), or denied
  (privileged ports need root to test/bind).
- Speed numbers are now explicitly labelled "short test, capped —
  not your full bandwidth" wherever download/upload sanity figures
  print (server mode, deep report, control-server line, upload
  advisory), so a capped 50 Mbps reading is never mistaken for the
  line's real speed.

## [0.8.4] — 2026-12-14

### Added
- Server mode (roadmap phase 4): main-menu entry
  "2) Server — test this server's firewall" (Commercial → 3,
  Settings → 4), plus `--server` flag. Run on the server itself,
  no root required: outbound egress (TCP 443/80/53), DNS
  cleanliness (canary + DoH/DoT), listening TCP/UDP ports from
  /proc, bind test on common VPN ports (TCP 443/8443/30130-30132,
  UDP 443/8443/30132/30133), IPv4/IPv6 route presence, default
  route / resolv.conf / clock hints, stability and throughput
  sanity. Ends in a plain "this server can serve" verdict
  (REALITY/TCP, UDP protocols, DNS). Honesty limit stated in the
  report: bindable is not reachable from the internet — inbound
  reachability needs an external probe and stays labelled
  unmeasured. Saved as the profile `server_mode` section; Last
  results shows the last server verdict. See docs/server-mode.md.
- Manual test now shows an example line under the prompt
  ("Example: google.com, youtube.com, example.com:8443") so
  ordinary users can copy the format.

## [0.8.3] — 2026-12-14

### Added
- Core recommendation (roadmap phase 3): the result now names the
  best core for the user — Xray, sing-box, either, or neither
  (app-specific) — derived from the top-scoring ranked methods and
  which core can run them, with one plain reason line. Xray-only
  strengths: REALITY+XHTTP, VLESS encryption (mlkem; sing-box has
  no XHTTP transport and no VLESS encryption field), mKCP.
  sing-box-only: Hysteria2, TUIC, ShadowTLS, AnyTLS, NaiveProxy.
  Both: VLESS+TCP/gRPC+REALITY, Shadowsocks 2022, Trojan, VMess,
  WS. AmneziaWG is app-specific (Throne/Amnezia). Shown in the
  quick result, deep report, ranking, and Last results, right
  after the "Best for you" method; saved as the profile `core`
  section. Ranking rows now carry a compact core tag
  ([Xray]/[sing-box]/[both]/[app]). Verified on all field
  profiles: Xray.

### Fixed
- Version stamp on merged profiles (spotted by the maintainer): the gaming
  check merges into the previous scan's profile, so the exported
  log still showed the old tool version (0.8.1 after running
  0.8.2). Merging now refreshes `tool.version` and adds
  `updated_at`; `created_at` stays the original scan time.

## [0.8.2] — 2026-12-14

### Added
- Gaming check (roadmap phase 2): Personal menu 3, "Gaming check —
  ready to play?" (Manual test → 4, Last results → 5), plus
  `--gaming` flag. A fast focused test (~30-60 s, no root) on the
  connection as it is right now — plain internet, or the gaming/VPN
  service already switched on: 80 sequential ping-pong stability
  probes + 10 TCP-connect timings. Metrics: loss %, median/p95 RTT,
  jitter, longest stall, disconnect-risk estimate. Decisive
  verdict first — READY (loss 0, jitter <20 ms, p95 <150 ms) /
  RISKY (playable, expect spikes) / DON'T QUEUE (loss >5%, jitter
  >80 ms, 2+ probe stall, p95 >400 ms) — then the numbers and one
  plain sentence on what it means for a match, so a Dota 2 queue
  is never a blind gamble against a disconnect penalty. Calibrated
  on the 2026-12-14 Iran field path (loss 0%, jitter 64-71 ms,
  p95 ~221 ms → RISKY, matching reality). Honesty line included:
  the path to the probe endpoint is measured, not the game server.
  Result saved into the profile JSON (`gaming` section), shown in
  Last results. Thresholds documented in docs/gaming.md.

## [0.8.1] — 2026-12-14

### Fixed
- Stability probe measured itself (field deep scan 2026-12-14): loss
  0% (60/60) but median RTT 1513 ms, p95 2938 ms, stability 90 —
  while ordinary DNS RTTs were 30–55 ms. The 50 ms-spaced burst
  queued replies on the path/resolver. Now sequential ping-pong
  (one probe in flight, 1 s per-probe timeout, worst case bounded),
  and the stability sub-score charges median RTT (>100 ms −10,
  >150 ms −25, >300 ms −40) so a 1.5 s path can never score 90
  again (that field profile now scores 50). High-latency advisory
  above 300 ms median. Old profiles unchanged.

### Added
- Ranking covers ALL current transports/protocols (21 methods, was
  7): ShadowTLS, AmneziaWG, TUIC, NaiveProxy, VLESS+TLS
  (TCP/gRPC/XHTTP/WS/HTTPUpgrade), Trojan+TLS, AnyTLS,
  VMess+WS+TLS, VLESS+mKCP, SOCKS5/HTTP plain proxy — each scored
  only from measured evidence with caps and partial confidence
  where the handshake is unmeasured, each row naming its core
  (Xray / sing-box / both / app-specific). Plain-TLS rows score
  35–45 under measured SNI filtering, never above REALITY;
  AmneziaWG capped 50, never above REALITY on partial UDP evidence.
  Verified on all 2026-12-14 field profiles: REALITY gRPC stays
  best (90), Shadowsocks second. Recipes add partial
  tuic/amneziawg/shadowtls recommendations.

## [0.8.0] — 2026-12-14

### Added
- Packet loss and jitter measurement (roadmap phase 1; Iran's
  internet is heavily lossy right now). New `stability` group in
  quick (20 probes) and deep (60) tiers: a spaced burst of DNS
  queries over UDP to 1.1.1.1:53, unique transaction ids, no
  root/admin needed. Reports loss %, jitter, median/p95 RTT —
  labelled as path loss to that endpoint, never a global claim;
  unmeasured stays `null`. New `stability` sub-score
  (100 − 4×loss%, jitter penalties). Method ranking charges
  measured loss by sensitivity: UDP methods most, TCP least;
  profiles without the group score exactly as before (verified on
  the 2026-12-14 field profiles). Advisories above 5% / 15% loss.

## [0.7.7] — 2026-12-14

### Fixed
- REALITY score tanked by one inconclusive probe (field quick scan
  2026-12-14, Iran internet): the single random-SNI probe timed
  out (previous scans same network: ok), so the old formula scored
  REALITY 60 and crowned Shadowsocks (69) "Best for you", even
  though seven allowed sites completed TLS in the web group of the
  same profile and gRPC+REALITY is field-best from Iran. A timeout
  is weak evidence (packet loss / path hiccup to the probe IP);
  only an active reset proves unfamiliar names are punished. Now:
  random reset + blocking → 60; random timeout with web TLS
  completions → 90; random timeout with no web corroboration → 75
  (inconclusive middle). Regression test uses the exact field
  shape.

## [0.7.6] — 2026-12-14

### Fixed
- Scoring honesty audit (field runs 2026-12-14, quick + deep on Iran
  internet; directive: no method unjustifiably high or low, a score
  may only claim what the probe proved). VLESS+WS+CDN scored 70
  "good" above Shadowsocks on download-complete + TLS control alone,
  though no WebSocket upgrade was measured and TLS WebSocket is
  strangled from Iran: capped at 50 (complete+TLS → 50, complete →
  40, incomplete → 25), recipe stays `partial` with a
  handshake-not-measured note and now requires the download to have
  actually completed. WireGuard's 70 cap was inconsistent — STUN
  proves only generic UDP, weaker evidence than Hysteria2's QUIC
  reply: capped at 40 (both STUN → 40, one → 25). Shadowsocks
  reweighted TCP 85% / UDP 15% (UDP relay is optional) and credits
  measured custom-port TCP egress when the control server answers:
  field profiles now score it 69 (quick) / 67 (deep), above WS+CDN.
  Sub-scores: real_throughput counts thin upload (<1 Mbps) and
  stalled control-server transfers (deep field profile 100 → 60);
  udp_liveness charges partial QUIC (80 → 60); tls_freedom is
  tier-fair (proportional blocked penalty, web TLS evidence counts;
  quick field profile 16 → 32, deep stays 52); dns_health and the
  resolver advisory no longer treat unprobed DoH/DoT (quick tier)
  as unreachable (quick DNS 15 → 25). Regression tests use the
  2026-12-14 field shapes.

## [0.7.5] — 2026-12-14

### Fixed
- Hysteria2 score was over-optimistic (field run 2026-12-14, quick
  scan on Iran internet): QUIC answered a version-negotiation probe
  on 1.1.1.1 and one STUN server replied, so the old formula scored
  Hysteria2 60% "fair" — yet the real Hysteria2 field test
  (2026-12-11) gave no ping from Iran on UDP 443 or 8443, with the
  server healthy and reachable from Sweden. A QUIC reply from a
  famous anycast IP is not a Hysteria2 handshake to an arbitrary
  server; DPI can allow generic QUIC to known IPs while strangling
  real QUIC tunnels. The score is now capped at 50, WireGuard-style
  ("handshake not measured"): QUIC on every endpoint + both STUN →
  50; QUIC on some endpoints + both STUN → 40; QUIC only → 30;
  STUN only → 15; neither → 0. The 2026-12-14 field profile now
  scores Hysteria2 30% "poor", ranked last below WireGuard. The
  recipe engine's `hysteria2` recommendation confidence drops from
  `measured` to `partial` with a "handshake was not measured;
  spot-check first" note. Regression tests cover the field shape
  and the cap.

## [0.7.4] — 2026-12-07

### Fixed
- Ranking/recipe contradiction on throttled networks (field run
  2026-12-07 15:02, quick scan): a stalled perf download (mode
  "throttled", 0.542 Mbps) was charged against REALITY only (90 →
  70) while Shadowsocks carried no such penalty, so the recipe's #1
  (vless-reality, measured) ranked below Shadowsocks at 76% and
  WS+CDN dropped to 20%. The perf-download stall penalty is removed
  from every transport score in `ranking.py` (REALITY and WS+CDN):
  a stall is network-level throttling that hits every transport
  equally and cannot rank one below another. The stall stays visible
  where it belongs — mode "throttled", the `real_throughput` score,
  and the report. Regression tests use the archived v0.7.3 quick
  profile: REALITY is 90% and ranked first, and recipe and ranking
  agree on it.

## [0.7.3] — 2026-12-07

### Added
- Quick tier now measures UDP in light mode (field feedback,
  2026-12-07): the `udp` group runs in the quick scan with the same
  STUN (Google 19302, Cloudflare 3478) and QUIC (1.1.1.1, 8.8.8.8 on
  UDP/443) endpoints as the deep scan, one attempt each, no retries,
  2.0 s per-probe timeout (worst case 8 s, so the quick scan stays
  about a minute). The quick profile now carries real `udp` results
  and a `udp_liveness` score, and the quick ranking scores Hysteria2
  (from QUIC) and WireGuard (from UDP egress / STUN) instead of
  "not measured". One short UDP line was added to the quick plain
  summary. The deep scan's UDP group is unchanged.
- New `services` group, deep scan only (the maintainer: deep must cover
  everything): package registries (github.com, gitlab.com,
  registry.npmjs.org, pypi.org, hub.docker.com, crates.io,
  proxy.golang.org) and dev/cloud services (aws.amazon.com,
  cloudflare.com, console.cloud.google.com, portal.azure.com) via the
  staged DNS → TCP → TLS → HTTP machinery, plus SSH (TCP 22 to
  github.com, banner read), git protocol (TCP 9418 connect), and
  SMTP (smtp.gmail.com:587 — 220 banner, EHLO, STARTTLS advertised
  and answered). Evidence only, no new sub-score; one short section
  in the deep result summary, full detail in the profile.

## [0.7.2] — 2026-12-07

### Changed
- Ranking now appears at the end of the scan itself (field feedback,
  2026-12-07): after the quick scan's plain summary and after the
  deep scan's result summary, the ranked methods with bars are shown
  before the "Export the full diagnostic log?" prompt — the same
  render used by Personal -> Last results, reading the just-saved
  profile, so both views always show the same rows and scores. Last
  results is unchanged for re-viewing the ranking later. Flag mode
  (`--quick` / `--full`) shows the ranking the same way.

## [0.7.1] — 2026-12-07

### Fixed
- Recipe engine ignored web-group and DNS evidence (v0.7.0 bug 1):
  the first v0.7.0 quick field run (Iranian Wi-Fi, 2026-12-07) showed
  8 of 13 sites blocked and DNS poisoning on all 4 canaries, yet the
  recipe said "most-transports — no filtering signature was measured".
  Web verdicts (blocked_at_tls / blocked_at_tcp / blocked_at_http)
  and DNS poisoning now count as filtering signatures. When web
  blocking is measured, the recipe returns the same measured
  vless-reality recommendation the full scan gives (blocked names
  reset, random SNI ok), with camouflage candidates drawn from the
  TLS probes plus the names that completed TLS in the web check. The
  "most-transports" fallback now fires only when no filtering
  signature was measured at all; when filtering was measured but no
  transport-specific evidence exists, a partial (or untested, if no
  TLS handshake completed anywhere) vless-reality is returned
  instead, keeping the "run the full scan for a firmer verdict" note.
- REALITY ranking score was too fragile (v0.7.1 bug 2): it derived
  from the raw TLS-freedom number, so the quick tier's single reset
  allowed probe sank it to 16% "poor" even though five sites had
  completed TLS in the same profile. The score is now the
  measured-REALITY score — 90 when an allowed name completes TLS
  anywhere in the profile (SNI probes or web TLS stages) and the
  camouflage is viable, 60 when blocking is measured but random SNI
  is punished too, 20 when no handshake completed anywhere — minus
  20 only for a stalled perf download. A stalled control-server
  download is no longer charged against the REALITY transports: it
  is bulk throttling on the path to that one server, not evidence
  against the transport (friends use gRPC+REALITY daily at full
  speed on the same network); the stall stays visible in the server
  section of the report, where it belongs. Hysteria2 now scores 70
  (not 90) when QUIC answered on only some probed endpoints — the
  field profiles answer on 1.1.1.1 and time out on 8.8.8.8. The
  ranking agrees with the recipe engine's top recommendation on
  both 2026-12-07 field profiles (quick 14:25, deep 14:32): REALITY
  first, at 90%.
- Quick summary: a site that completed TLS and then got HTTP 403/451
  keeps its blocked_at_http verdict, but the plain summary now notes
  the site itself refused — not necessarily the firewall.

## [0.7.0] — 2026-12-07

### Added
- New menu structure (design doc v0.3). Main menu: 1. Personal,
  2. Commercial, 3. Settings, 0. Exit. Personal holds the scan levels
  (1. Quick scan, 2. Deep scan, 3. Manual test, 4. Last results).
  Commercial exists as a placeholder — it says commercial mode is
  coming in 0.8.0; no operator features are built yet.
- Quick scan tier (`fwcheck/tiers.py`): the ordinary user's scan,
  about a minute. Target set: social (Instagram, Telegram, WhatsApp,
  YouTube, X, TikTok), AI tools (ChatGPT, Claude, Gemini, Grok),
  everyday (Google, Wikipedia, Gmail via mail.google.com). Short DNS
  (canaries only, one attempt each, system + 1.1.1.1, no DoH/DoT),
  short TLS matrix (1 allowed + 2 blocked names + random, no no-SNI
  probe), small perf download (500 KB) and upload (100 KB), and the
  server group in light mode (health + page + TLS only, no transfers).
  Ends with a plain-language summary (which sites open, which blocked,
  one recommendation) instead of scores.
- Deep scan tier: the existing full scan, unchanged.
- Manual test: prompt for the user's own targets (comma-separated
  domains, optional `:port`), validated, then the staged machinery
  (DNS → TCP → TLS → HTTP) runs on each and reports a verdict per
  target. Empty input goes back to the menu.
- Settings → My server (`fwcheck/config.py`, `~/.fwcheck/config.json`):
  enter a server URL once; it is validated as http(s) and live-checked
  with GET /health before saving, then it joins every scan
  (`--server-url` still overrides). An unreachable configured server
  makes the server group report unreachable and the scan continues.
  Settings also has a guide option explaining why the server must run
  the measurement service and what it needs.
- Last results: method ranking (`fwcheck/ranking.py`). Reads the last
  profile and ranks VLESS+REALITY (gRPC/XHTTP/TCP), Shadowsocks 2022,
  Hysteria2, WireGuard and VLESS+WS+CDN best to worst, each with a
  0–100 score computed from real measurements — formulas documented in
  the module and in docs/tests-reference.md. Anything unmeasured shows
  "not measured", never a guessed score. Displayed as block bars with a
  "Best for you" line. No profile yet → a plain message, not a crash.
- Admin nudge: at startup, when not running as admin/root, the menu
  prints one tip line ("for the most complete test, run as admin —
  raw-packet tests will be included; standard tests still run fully").
  Never a warning or a blocker.
- The control server now ships in the repo: `server/fwcheck-server.py`
  (same code as the production instance) + `server/README.md`
  (install steps, systemd unit, port, certificate). docs/control-server.md
  points at the repo copy.
- Profile gains a top-level `"tier"` field (`"quick"`, `"full"` or
  `"manual"`). No schema break: consumers must still treat missing
  sub-scores as untested.

### Changed
- `--quick` now runs the quick tier (was: DNS group only). `--full`
  still runs all groups. The menu's old "choose test groups" and
  "update" options are gone; the structure above replaces them.
- The admin note at startup is now a tip toward admin, not a
  "tests will be skipped" warning.

### Tests
- 64 tests (40 carried over + 24 new): quick target sets, manual
  parsing/validation, ranking scores from fabricated profiles
  (including the "not measured" path and a legacy v0.6.0 profile
  without the "stalled" flag), config save/load + live-check validation
  (mocked), server light mode, quick-mode group parameters (mocked
  probes), and the admin-tip/commercial strings.

## [0.6.1] — 2026-12-07

### Fixed
- Control-server stall measurement (`fwcheck/tests/server.py`): the
  first field run (v0.6.0, Iranian Wi-Fi, 2026-12-07) showed the bulk
  download returning headers and then 0 bytes in ~15 s, and the upload
  POST never reaching the server — while server-side logs proved the
  request arrived and 2 MB serve locally in ~9 ms. The stall is on the
  filtered path, not a server defect, and v0.6.0 reported it as a bare
  timeout. The transfers are now staged and timed precisely: download
  tries 200 KB first and the 2 MB step only if that lands; upload
  tries 50 KB first and the 300 KB step only if that lands. Each step
  records time-to-headers, time-to-first-body-byte, per-second bytes,
  and the exact stall point (bytes received/sent and time of the last
  byte) — a stalled transfer reports "stalled after X bytes", never
  just a timeout. Two real bugs fixed along the way: the download used
  `read(CHUNK)`, which waits for a full chunk and so counted a
  5 KB drip as 0 bytes (now `read1`), and the upload used urllib,
  which cannot report partial sends (now chunked sends over
  `http.client`, 5 s per-read/per-send stall threshold). The same
  `read(CHUNK)` undercount also affected the perf-group download
  (`fwcheck/tests/perf.py`), which feeds the real-throughput score —
  it now uses `read1` too, so slow paths are measured, not rounded
  down to zero. The report's
  "Control server" line shows the stall detail. Documented in
  docs/control-server.md.

## [0.6.0] — 2026-12-07

### Added
- Control-server group (`fwcheck/tests/server.py`): measures against
  the fwcheck control server, a reference host we run ourselves
  (default `https://your-server.example:8443`, overridable with
  `--server-url`). Probes `GET /health` (liveness), `GET /` (reference
  page with a title marker), a staged 2 MB `GET /dl` download with
  timing, a 300 KB `POST /up` upload, and `GET /tls` (the TLS version
  and cipher the server saw). Results land in `results.server`
  (`reachable`, `health_ok`, `page_status`, `download`, `upload`,
  `tls`, `error`); an unreachable server degrades gracefully — the
  group reports unreachable and the scan goes on. Documented in
  docs/control-server.md and docs/tests-reference.md. No new sub-score:
  the group is evidence for the recipe engine, like the web group.
  The server runs as a systemd unit (`fwcheck-server`, port 8443);
  see server/README.md.

## [0.5.0] — 2026-12-07

### Added
- Staged web connectivity group (`fwcheck/tests/web_steps.py`):
  per site, one connection walks DNS → TCP → verified TLS → HTTP GET,
  and the verdict names the stage that stopped it (`reachable`,
  `blocked_at_dns`, `blocked_at_tcp`, `blocked_at_tls`,
  `blocked_at_http`). Control and blocked canary domains, same sets as
  the DNS/TLS groups. TLS is verified on purpose — a browser checks
  certificates, so a poisoned IP serving the wrong certificate fails
  visibly at the TLS stage. Blockpage detection stores only the marker
  name, never page content. Documented in docs/web-steps.md and
  docs/tests-reference.md. No new sub-score: the group is evidence for
  the recipe engine, like the SNI matrix.

## [0.4.1] — 2026-12-06

### Fixed
- False whitelist verdict in the field: on a healthy filtered network,
  two transient UDP timeouts (wikipedia.org, www.google.com via
  1.1.1.1, while 8.8.8.8 and 9.9.9.9 answered everything) flipped the
  mode to whitelist-or-blackout, zeroed the DNS score and promoted the
  emergency recipe. Three hardenings:
  * every DNS query is retried once before a failure is recorded;
  * canary verdicts are read from the healthiest resolver, and
    "control dead" now requires the control domains to fail on the
    best resolver too, not just one;
  * the whitelist mode label requires both measured planes (DNS
    control and TLS-allowed) dead when both ran.
  The run that exposed this is archived with the project records.

## [0.4.0] — 2026-12-06

### Added
- Recipe engine v1 (`fwcheck/recipes.py`): profile → ranked transport
  recommendations with measured/partial/untested confidence, each
  citing its measurements; advisories for throttling, poisoned DNS and
  thin upload. Documented in docs/recipes.md. Recommendations are
  embedded in the profile and shown in the summary.
- Profile history: every scan also saves a timestamped copy under
  `~/.fwcheck/history/` — scans no longer overwrite each other.

### Validation
- The engine's first input was the real Iranian-Wi-Fi profile: it
  ranked vless-reality first, proposed only the camouflage name that
  had actually won that network's SNI matrix, enabled UDP transports
  from the measured QUIC liveness, and advised resolving inside the
  tunnel — matching independent knowledge of that network.

## [0.3.0] — 2026-12-06

### Added
- Performance group: staged 2 MB download with stall/gap detection and
  per-second throughput buckets; separate 300 KB upload measurement.
  Feeds the `real_throughput` sub-score and the `throttled` mode label.
- UDP group: STUN liveness (validated replies) and a QUIC
  version-negotiation trigger to UDP/443. Feeds `udp_liveness`.
- First field validation: v0.2.1 ran on a real filtered connection
  (a real test from Iran, 2026-12-06) and its verdict matched the research
  model — on-path DNS poisoning on all resolvers, SNI resets, DoH/DoT
  dead (profile archived with the project records).

### Fixed
- Android system-resolver discovery now also tries the absolute
  /system/bin/getprop path (getprop is not always on Termux's PATH).

## [0.2.1] — 2026-12-06

### Fixed
- Android/Termux: the system resolver is now discovered via the
  net.dns1/net.dns2 system properties (Android has no resolv.conf).
  When no system resolver exists, the DNS group says so and reads its
  canary verdicts from a public resolver instead of failing against an
  invented localhost address and reporting a false whitelist verdict.

## [0.2.0] — 2026-12-06

### Added
- TLS/SNI test group: reaction matrix against a control IP (allowed /
  blocked / random / no SNI), with `tls_freedom` scoring and mode-label
  integration.

### Changed
- Project content is English-only for now, to minimise errors while the
  codebase is young. The i18n layer remains, so translations can be
  added later without engine changes. Removed the Persian UI strings,
  README_FA.md, and the menu language toggle.

## [0.1.0] — 2026-12-06

### Added
- Repository scaffold: package layout, interactive menu + flag mode,
  English/Persian UI strings.
- DNS test group: resolver comparison with poisoning detection
  (10.10.34.0/24), canary domains, DoH and DoT reachability probes.
- Scoring engine (DNS sub-score + connection-mode label) and JSON
  profile schema v1.
- Opt-in timestamped diagnostic log.
- Documentation set: getting started, tests reference, scoring,
  profile format, architecture, security.

[Unreleased]: https://github.com/izumiDeLini/fwcheck/compare/v0.11.2...HEAD
[0.11.2]: https://github.com/izumiDeLini/fwcheck/compare/v0.11.1...v0.11.2
[0.11.1]: https://github.com/izumiDeLini/fwcheck/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/izumiDeLini/fwcheck/compare/v0.10.3...v0.11.0
[0.10.3]: https://github.com/izumiDeLini/fwcheck/compare/v0.9.4...v0.10.3
[0.9.4]: https://github.com/izumiDeLini/fwcheck/releases/tag/v0.9.4

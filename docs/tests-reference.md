# Tests reference

Every probe fwcheck sends is documented here: what is sent, to whom, and
what the answers prove. If it is not in this document, fwcheck does not
send it.

## Group: DNS (`dns`)

### Resolver comparison with poisoning detection
- **Sends:** one A-record query per canary domain, over UDP/53, to the
  system resolver and to 1.1.1.1, 8.8.8.8, 9.9.9.9.
- **Canary domains:** blocked-in-Iran set — `youtube.com`,
  `instagram.com`, `x.com`, `telegram.org`; control set —
  `example.com`, `wikipedia.org`, `www.google.com`.
- **Proves:** answers inside **10.10.34.0/24** are injected by the
  censor's DNS poisoner (a documented signature of Iran's injector);
  missing answers for blocked names with healthy controls show
  resolver-level blocking; clean public-resolver answers show a usable
  escape path.

### DoH reachability
- **Sends:** one HTTPS GET (`example.com`, type A, `application/dns-json`)
  to Cloudflare and Google DoH endpoints.
- **Proves:** whether DNS-over-HTTPS survives — and, combined with the
  UDP results, whether blocking is name-based or IP-based.

### DoT reachability
- **Sends:** a TLS handshake to port 853 of 1.1.1.1 (SNI
  `cloudflare-dns.com`) and 8.8.8.8 (SNI `dns.google`).
- **Proves:** whether DNS-over-TLS is open, reset, or silently dropped —
  and whether the two providers are treated differently.

## Group: TLS and SNI (`tls`)

### SNI reaction matrix
- **Sends:** TLS handshakes to one control IP (1.1.1.1:443, an anycast
  address that serves TLS for many names), varying only the SNI:
  allowed names (`one.one.one.one`, `www.cloudflare.com`), blocked
  names (`youtube.com`, `instagram.com`, `x.com`, `telegram.org`), one
  random nonexistent name, and no SNI at all. Certificate trust is not
  verified — the question is whether the handshake completes.
- **Proves:** if an allowed name completes while a blocked name is reset
  at the *same* IP, the middlebox reads SNI. The reaction shape —
  instant RST vs silent timeout vs success — classifies the censor's
  mode per operator. The random-name probe separates "this name is
  banned" from "any unfamiliar name is banned"; the no-SNI probe
  separates SNI filtering from plain IP/port filtering.

## Group: Performance (`perf`)

### Staged download with stall detection
- **Sends:** an HTTPS download of 2 MB from Cloudflare's public speed
  endpoint, read in chunks; every chunk's arrival gap is timed and the
  per-second byte counts are recorded.
- **Proves:** whether a real flow *survives* — a download that dies
  part-way or shows multi-second gaps is the signature of packet/byte
  -count throttling, which a one-shot speed test cannot see.

### Upload measurement
- **Sends:** a 300 KB HTTPS POST to the same control host.
- **Proves:** the upload ceiling, measured separately on purpose —
  field research on filtered networks found upload crushed below
  0.1 Mbps while download looked usable, which silently kills calls
  and file sends.

## Group: UDP and QUIC (`udp`)

### STUN liveness
- **Sends:** one STUN binding request each to Google and Cloudflare
  STUN servers (UDP 19302 / 3478); replies are validated against the
  request's transaction ID.
- **Proves:** generic UDP egress works at all, on non-53 ports.

### QUIC version-negotiation trigger
- **Sends:** a 1200-byte QUIC long-header packet with a reserved
  "grease" version to UDP/443 of 1.1.1.1 and 8.8.8.8.
- **Proves:** a QUIC server must answer with a Version Negotiation
  packet; any answer proves the QUIC path is alive, silence on both
  endpoints means UDP/443 is dropped or blocked.

### Light mode (quick tier)
- The quick scan runs the same group with the same endpoints, one
  attempt each, no retries, 2.0 s per-probe timeout (worst case 8 s),
  so Hysteria2 and WireGuard get measured in the quick ranking
  instead of showing "not measured". The deep scan uses the 3.0 s
  timeout.

## Group: Packet loss and jitter (`stability`, v0.8.0)

### DNS burst probe

Sequential ping-pong DNS queries over UDP to 1.1.1.1:53 (a resolver
the tool already uses; no root/admin needed): send one query, wait
for its reply (unique transaction id) or a 1 s timeout, then the
next — never more than one in flight (v0.8.1). 20 probes quick, 60
deep; worst case bounded (20 s / 60 s if every probe is lost). The
v0.8.0 burst queued its own replies and inflated RTT absurdly in
the field (median 1513 ms vs ordinary 30–55 ms DNS RTTs). No reply
before the per-probe timeout = lost.
Reports loss %, jitter (mean absolute successive RTT difference),
median and p95 RTT. This is loss/jitter on the path to that one
endpoint and is labelled as such everywhere; if it cannot run, the
score is `null`, never invented. Advisories fire above 5% loss
(warn) and 15% (severe).

## Group: Staged web connectivity (`web`)

### DNS → TCP → TLS → HTTP, per site
- **Sends:** for each of the seven canary domains (controls
  `example.com`, `wikipedia.org`, `www.google.com`; blocked
  `youtube.com`, `instagram.com`, `x.com`, `telegram.org`): one system
  -resolver lookup, one TCP connect to port 443, one *verified* TLS
  handshake with SNI = the site name, then one `GET /` over that same
  connection.
- **Proves:** exactly where a site stops loading — DNS (poisoned or
  failing), TCP (reset/dropped), TLS (reset, or a poisoned IP serving
  the wrong certificate, which a browser would refuse), or HTTP (403 /
  451 / blockpage text). A 404 or 500 still counts as reachable: the
  path works, the server answered. See [docs/web-steps.md](web-steps.md)
  for the verdict table and the blockpage rule.

## Group: Control server (`server`)

### Probes against your configured server (optional)
- **Sends:** to the server you configured in Settings → My server
  (none is built in; `--server-url` overrides for one run):
  `GET /health` (liveness), `GET /` (reference page, expecting HTTP
  200 and the title marker), a staged download — a 200 KB step first,
  then the 2 MB step only if that lands — read with `read1` and timed
  per read, and a staged upload — 50 KB, then 300 KB — sent in chunks
  over `http.client` so partial sends are counted, plus `GET /tls`
  (the TLS version and cipher the server saw). Each step records
  time-to-headers, time-to-first-byte, per-second bytes, and the exact
  stall point (`stalled_after_bytes`, `stalled_stage`) when a read or
  send times out (5 s threshold).
- **Proves:** whether the path to a host *you* run is clean — the other
  groups measure against third parties, where a slow or dead third
  party looks exactly like a filtered network. Here both ends are
  known, so a failure is a failure on the path. A server that does not
  answer is reported unreachable and the scan goes on; it never kills
  the run. See [docs/control-server.md](control-server.md) for the
  endpoints, the caps, and the deployment.

## Group: Registries, dev services and protocols (`services`)

Deep scan only. The professional's scan covers what a professional
actually needs — package registries, dev/cloud consoles, and the
plain protocols a tunnel must carry.

### Registries and dev/cloud services (HTTPS)
- **Sends:** the staged DNS → TCP → TLS → HTTP check
  (`web_steps.check_site`) for each of `github.com`, `gitlab.com`,
  `registry.npmjs.org`, `pypi.org`, `hub.docker.com`, `crates.io`,
  `proxy.golang.org`, and `aws.amazon.com`, `cloudflare.com`,
  `console.cloud.google.com`, `portal.azure.com`.
- **Proves:** whether the services a developer opens every day load
  at all, and at which stage they stop — the same verdicts as the
  web group (`reachable`, `blocked_at_dns`, `blocked_at_tcp`,
  `blocked_at_tls`, `blocked_at_http`).

### SSH, git, SMTP (plain TCP + banner)
- **Sends:** one TCP connect to `github.com:22` and read of the SSH
  banner (must start with `SSH-`); one TCP connect to
  `github.com:9418` for the git protocol (the git daemon sends no
  banner, so a successful connect is the check); one TCP connect to
  `smtp.gmail.com:587`, read of the `220` banner, `EHLO`, and a check
  whether `STARTTLS` is advertised — and, if it is, whether it
  answers `220`.
- **Proves:** whether the plain protocols survive the network, which
  the HTTPS checks cannot say. Short timeouts (5 s), one attempt
  each, no retries.
- Evidence only: no new sub-score. One short section in the deep
  result summary; the full per-target detail lives in the profile
  under `results.services`.

## Scan tiers

One measurement core, three depths. The groups above are the same
probes; the tiers choose which run and how much of each.

### Quick tier (ordinary user, ~1 minute)

- **Web:** the ordinary-user set — social (`instagram.com`,
  `telegram.org`, `whatsapp.com`, `youtube.com`, `x.com`,
  `tiktok.com`), AI tools (`chatgpt.com`, `claude.ai`,
  `gemini.google.com`, `grok.com`), everyday (`google.com`,
  `wikipedia.org`, `mail.google.com`).
- **DNS:** canaries only, one attempt per domain, resolvers = system
  (if any) + `1.1.1.1`; no DoH/DoT.
- **TLS:** 1 allowed + 2 blocked names + random; the no-SNI probe is
  skipped.
- **Perf:** 500 KB download, 100 KB upload.
- **UDP:** light mode — same STUN/QUIC endpoints as the deep scan,
  one attempt each, 2.0 s per-probe timeout, so Hysteria2 and
  WireGuard get measured instead of showing "not measured".
- **Server:** light mode — health + page + TLS only, no transfers.
- Ends with a plain-language summary (open/blocked sites, one
  recommendation), not scores.

### Deep tier (professional)

All groups, full matrices, full sizes — the scan `--full` runs. The
deep scan also runs the `services` group: package registries,
dev/cloud consoles, and the plain protocols (SSH, git, SMTP).

### Manual test

The user types comma-separated domains, optionally with `:port`.
Each target is validated (a domain with a dot; port 1–65535) and then
walked through the same staged machinery as the web group
(DNS → TCP → TLS → HTTP), one verdict per target. The result is a
`web`-shaped entry in the profile with `"tier": "manual"`.

## Method ranking (Last results)

Personal → Last results reads the last profile and scores connection
methods from the measurements in it — never guessed. Formulas:

- **VLESS + REALITY (gRPC / XHTTP / TCP):** the measured-REALITY
  score — 90 when an allowed name completes TLS anywhere in the
  profile (SNI probes or the web group's TLS stages) and the
  camouflage is viable, 60 when blocking is measured and the
  random SNI is actively reset too, 75 when the random probe only
  timed out with no web-group handshake to corroborate (a timeout
  is inconclusive, not filtering evidence; v0.7.7), 20 when no TLS
  handshake completed anywhere. A random-probe timeout never tanks
  the score when allowed handshakes complete in the web group. A
  stalled download is NOT charged — neither the perf download nor
  the control-server download: a stall is network-level throttling,
  which hits every transport equally and so cannot rank one
  transport below another; it stays visible in the mode
  ("throttled"), the throughput score, and the report. The three
  transports share the camouflage evidence, so they share the score;
  their order (gRPC, XHTTP, TCP) is field experience from Iran
  (Dec 2026).
- **Hysteria2:** QUIC answered on every probed endpoint + both STUN
  servers → 50, capped; QUIC answered on some endpoints + both
  STUN servers → 40; QUIC only → 30; STUN only → 15; neither → 0.
  Needs the UDP group. The cap is deliberate (v0.7.5): a QUIC
  version-negotiation reply from a famous anycast IP (1.1.1.1) is
  not a Hysteria2 handshake to an arbitrary server — DPI can allow
  generic QUIC to known IPs while strangling real QUIC tunnels
  (field evidence, Iran, Dec 2026: QUIC answered, yet Hysteria2
  gave no ping on UDP 443 or 8443). Like WireGuard, the handshake
  itself was not measured.
- **WireGuard:** both STUN servers → 40, capped; one STUN server →
  25; none → 0. Needs the UDP group. The cap sits below
  Hysteria2's (v0.7.6): STUN proves only generic UDP egress to
  famous servers — no WireGuard-shaped packet was sent and the
  plain handshake is DPI-identifiable, so weaker evidence must not
  outscore a QUIC reply.
- **Shadowsocks 2022:** TCP egress (fraction of web sites whose TCP
  stage connected), raised to at least 0.9 when the control server
  answered on its non-standard port (measured custom-port TCP
  egress), weighted 85%, plus UDP liveness (STUN fraction) at 15%
  — UDP relay is optional, Shadowsocks works TCP-only, so partial
  STUN must not drag it down (v0.7.6). Capped at 80: the handshake
  itself was not measured. Needs the web, UDP, or server group.
- **All other current transports/protocols (v0.8.1):** ShadowTLS
  55 filtered / 65 open (sing-box; real-site TLS camouflage, capped);
  AmneziaWG both STUN → 50, one → 35 (app-specific — Throne/Amnezia,
  not v2rayNG; obfuscated WireGuard, capped); TUIC QUIC evidence
  capped 45 (sing-box); plain-TLS family — VLESS+TLS
  (TCP/gRPC/XHTTP 40/60, WS/HTTPUpgrade 35/55), Trojan+TLS 40/60,
  AnyTLS 40/55, NaiveProxy 45/60, VMess+WS+TLS 35/50 — scored from
  TLS/SNI evidence: measured SNI filtering caps them low (real SNI
  exposed), open TLS scores moderately, dead TLS 15–20; never above
  REALITY on a filtered profile. VLESS+mKCP capped 35 (Xray,
  distinctive UDP). SOCKS5/HTTP plain proxy: TCP egress, capped 30,
  last resort. Every row names its core (Xray / sing-box / both /
  app-specific).
- **VLESS + WS + CDN:** download complete and a TLS handshake
  completed somewhere → 50, capped; download complete only → 40;
  incomplete → 25. A completed download plus TLS control does not
  prove a WebSocket upgrade to a CDN-fronted endpoint survives
  SNI/DPI filtering (field evidence, Iran, Dec 2026: TLS WebSocket
  strangled, yet the old formula scored 70 "good" above
  Shadowsocks). A stalled download is NOT charged beyond the
  incomplete step (v0.7.4). Needs the perf group.

A method whose evidence group did not run scores nothing and is shown
as "not measured". Verdict words: ≥85 excellent, ≥65 good, ≥40 fair,
below that poor.

## Planned groups (design references)

- **Micro-burst** — a short pipelined burst (6 packets) for loss and
  rate-limit behaviour under load.
- **MTU discovery** — largest surviving payload per path, per direction.
- **Advanced tier (root, opt-in)** — fake-SNI scan, fragment A/B + OOB
  profiles, fronting viability per CDN, ECH readiness chain, DNS-tunnel
  feasibility per resolver.

## Gaming check

Personal → Gaming check reuses the stability probe with a larger
sample (80 ping-pong probes) plus a TCP-connect sample, and ends
in a READY / RISKY / DON'T QUEUE verdict. Thresholds:
docs/gaming.md.


v0.9.4 deep additions: stability 150 probes, larger capped transfers (10 MB/1 MB Cloudflare, 5 MB/1 MB control server), TLS/SNI 3 samples/name majority outcome, DNS comparison over 5 public resolvers with fastest-clean line, deep-only path group (IPv6 reachability; large-UDP fragmentation hint, inconclusive when small, not an MTU measurement). My-server toggle (Settings 2, default on): off removes control-server probes from scans.


v0.10.0: ranking covers 34 methods (was 21); emergency/niche rows (DNS tunnel, ICMP tunnel, IKEv2, MASQUE, XDrive) are deep-only. Deep expert group: staged probe counts application steps (lower bound on packets, labelled as such) to surface packet-count DPI limits; DNS-tunnel channel probe (long-label TXT query); ICMP echo via system ping. JSON profile gains `methods`: per-protocol status/reason/evidence/sub-scores/caps.

v0.10.1: My protocols mode (Personal 3, `--my-protocols`): deep
per-protocol test of the user's own endpoints from config share
links only (credentials parsed for host/port/SNI only,
never stored). TCP/UDP samples with latency/loss (UDP silence
inconclusive), TLS/SNI staged probe with death step, sustained
upload >=12 MB (real HTTP /up + /dl for control endpoints;
sustained send to raw protocol ports, labelled not protocol
throughput), expert log per protocol with status/reason/evidence/
sub-scores/caps. Control-server caps raised to 16 MB up/down.

Since v0.11.0: link parsing lives in `fwcheck/links.py` and is
fuzz-tested (`tests/test_links_fuzz.py`). A link is refused, never
half-read, when its port is not 1–65535 in ASCII digits, when its host
or SNI is not a plain name or IP address, or when its credential would
otherwise land in the host field (missing `@`, or an unescaped `/ ? #`
inside the credential). Legacy `ss://BASE64(method:password@host:port)`
links are decoded for host and port only. Saved results can be
compared (`--compare`), watched over time (`--watch`, quick scan
repeated, changes only) and turned into copy-pastable settings
(`--suggest`); see getting-started.md.

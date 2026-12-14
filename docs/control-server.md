# Control server

The control server is the reference host fwcheck measures against — a
small service we run ourselves, so both ends of a measurement are
known. When the DNS, TLS and web groups measure against third parties,
a slow or dead third party looks exactly like a filtered network. The
control server removes that ambiguity: if a probe fails against it,
the failure is on the path between the user and our server.

It is public on purpose (like `speed.cloudflare.com`): anyone may
measure against it. It keeps no client state and caps every response.

## Production instance

- **URL:** `https://your-server.example:8443`
- **Host:** edge-server-1 (Lightsail, Stockholm), systemd unit
  `fwcheck-server`
- **Certificate:** ZeroSSL, installed at `/etc/ssl/edge/le-fullchain.crt`
  (certificate + chain) and `/etc/ssl/edge/le.key` (private key), served
  by the unit via Python's `ssl` module (TLS 1.2 minimum)
- **Port:** 8443 TCP, open in the Lightsail firewall
- **Source:** `server/fwcheck-server.py` in this repo (stdlib only, no
  dependencies) — install steps in `server/README.md`

## Endpoints

| Endpoint | Method | What it does | Caps |
|---|---|---|---|
| `/health` | GET | `{"status": "ok", "version": "…"}` — liveness probe | — |
| `/` | GET | Small reference page titled "fwcheck control server" — "does a real page load?" | — |
| `/dl?bytes=N` | GET | Streams `N` bytes of deterministic filler in 64 KiB chunks | `1..10 MB` |
| `/up` | POST | Reads the body, answers `{"received": N}` | body `0..5 MB` |
| `/tls` | GET | `{"tls_version": …, "cipher": …, "client_cert_present": …}` — what the server saw of the client's handshake | — |

Unknown paths answer `404 {"error": "unknown endpoint"}`; out-of-range
sizes answer `400`. The payload content is never interpreted — it is
filler by design, so no user data ever passes through the server.

## Deployment

The unit runs `fwcheck-server.py` with the certificate and key above.
Restart it after a certificate renewal:

```
sudo systemctl restart fwcheck-server
sudo systemctl status fwcheck-server
```

Logs go to stdout (journald): `sudo journalctl -u fwcheck-server -f`.
Health check from anywhere:

```
curl -s https://your-server.example:8443/health
```

## How the client uses it

The `server` test group (`fwcheck/tests/server.py`) runs last in a full
scan. It probes `/health` first — if that fails, the group reports
unreachable and the rest is skipped. Then it fetches the reference
page (expecting HTTP 200 and the title marker), runs staged download
and upload transfers with timing, and asks `/tls` what the server saw.
Results land in `results.server` of the profile; there is no sub-score
for the group — it is evidence, like the web group.

Transfers are staged and every read/send is timed, so a stall is
measured precisely instead of reported as a bare timeout:

- **Download:** a 200 KB step first, then the 2 MB step only if the
  first one completed. Each step records time-to-headers,
  time-to-first-body-byte, per-second received bytes, and — when a read
  times out — the exact stall point (bytes received, time of the last
  byte). Reads use `read1`, so a partial chunk counts: a drip of a few
  kilobytes is measured, not rounded down to zero.
- **Upload:** a 50 KB step first, then the 300 KB step. The body is
  sent in chunks over `http.client` (urllib cannot report partial
  sends), so a stalled send records how many bytes actually left the
  client and whether the stall happened while sending or while waiting
  for the answer. The upload therefore bypasses any proxy environment
  urllib would use — the measurement is the direct path.
- A stalled transfer reports `stalled: true` with
  `stalled_after_bytes` and `stalled_stage` (`body`, `send` or
  `response`); the per-read/per-send stall threshold is 5 s. The
  report's "Control server" line shows the stall detail, e.g.
  `download stalled after 0 B (headers ok, no body byte arrived)`.

Point the group at another instance with the flag:

```
python3 fwcheck.py --full --server-url https://my-server.example:8443
```

Or save it once in Settings → My server (`~/.fwcheck/config.json`):
the saved URL is used for every scan until cleared, and the flag
overrides it for one run. The URL is validated with a live `/health`
check before it is saved — an address alone is not enough, the
measurement service has to run on the server.

The URL must start with `http://` or `https://`; anything else is
reported as an invalid server URL and no request is attempted. A local
test copy can be served over plain HTTP for development (the `/tls`
fields are then `null`, which is expected — there is no handshake to
report).

## Field finding (v0.6.0, 2026-12-07)

The first field run against the production server (Iranian Wi-Fi,
VPN off) showed the split clearly: small responses pass, bulk
transfers stall. Health answered, the reference page loaded (HTTP
200), TLS 1.3 negotiated — but the 2 MB download returned headers and
then 0 bytes in ~15 s, and the upload POST never reached the server at
all. Server-side logs proved the `/dl` request arrived and the same
2 MB serve locally in ~9 ms, so the stall is on the filtered path
between the user and the server, not a server defect. The profile is
archived with the project; v0.6.1 measures exactly this case — the
stall point, not just a timeout.

## Self-hosting

The server script has no dependencies beyond Python 3.9+ and a
certificate. Give it `--host`, `--port`, `--cert` and `--key` (or serve
it behind a reverse proxy that terminates TLS). Keep the caps as they
are: they are what make an open measurement endpoint safe to run.

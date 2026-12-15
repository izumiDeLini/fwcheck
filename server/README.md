# Control server

The reference host fwcheck measures against. The client measures your
connection *to* this server, so both ends of the measurement are known:
if a probe fails against it, the failure is on the path between the
user and this server, not at an unknown third party.

It is public on purpose (like `speed.cloudflare.com`): anyone may
measure against it. It keeps no client state and caps every response.
Standard library only — Python 3.9+, no dependencies.

## Run it (development)

The server always loads a certificate, so even a local copy needs
one. A throwaway self-signed certificate is enough for a local test:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout /tmp/fwcheck-test.key -out /tmp/fwcheck-test.crt \
  -subj "/CN=localhost"
python3 server/fwcheck-server.py --host 127.0.0.1 --port 8443 \
  --cert /tmp/fwcheck-test.crt --key /tmp/fwcheck-test.key
curl -sk https://127.0.0.1:8443/health
```

Point the client at it:

```bash
python3 fwcheck.py --full --server-url http://127.0.0.1:8443
```

## Install it (production)

1. Copy `fwcheck-server.py` to the server, e.g. `/usr/local/bin/`.
2. Get a certificate for the server's domain (free: ZeroSSL or
   Let's Encrypt) and note the full-chain certificate + private key
   paths.
3. Create `/etc/systemd/system/fwcheck-server.service`:

```ini
[Unit]
Description=fwcheck control server
After=network.target
[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/fwcheck-server.py --port 8443 --cert /etc/ssl/edge/le-fullchain.crt --key /etc/ssl/edge/le.key
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
```

4. Open the port in the firewall (8443 TCP) and start the unit:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now fwcheck-server
curl https://your-server.example:8443/health   # must answer {"status": "ok"}
```

Restart the unit after a certificate renewal:
`sudo systemctl restart fwcheck-server`. Logs go to stdout (journald):
`sudo journalctl -u fwcheck-server -f`.

## Endpoints

| Endpoint | Method | What it does | Caps |
|---|---|---|---|
| `/health` | GET | `{"status": "ok", "version": "…"}` — liveness probe | — |
| `/` | GET | Small reference page titled "fwcheck control server" | — |
| `/dl?bytes=N` | GET | Streams `N` bytes of deterministic filler in 64 KiB chunks | `1..16 MB` |
| `/up` | POST | Reads the body, answers `{"received": N}` | body `0..16 MB` |
| `/tls` | GET | `{"tls_version": …, "cipher": …, "client_cert_present": …}` | — |

Unknown paths answer `404 {"error": "unknown endpoint"}`; out-of-range
sizes answer `400`. The payload is filler by design — no user data ever
passes through the server.

## Production instance

- **URL:** `https://your-server.example:8443`
- **Host:** edge-server-1 (Lightsail, Stockholm), systemd unit
  `fwcheck-server`
- **Certificate:** ZeroSSL, `/etc/ssl/edge/le-fullchain.crt` + `/etc/ssl/edge/le.key`
- **Port:** 8443 TCP

See `docs/control-server.md` for how the client uses it and the field
findings from the first runs against it.

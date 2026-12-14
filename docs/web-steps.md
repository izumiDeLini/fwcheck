# Staged web connectivity (`web` group)

The other groups test one plane at a time. A real browser does all four
in a row — and a censor can stop it at any of them. This group walks
each canary site through the same four stages on one connection and
records exactly where it stops.

## The four stages

| Stage | What happens | Failure means |
|---|---|---|
| `dns` | Resolve the name with the system resolver | Poisoned answer (recorded, with the IPs) or no answer |
| `tcp` | Connect to the first resolved address, port 443 | Reset, silent timeout, or refused |
| `tls` | Verified TLS handshake, SNI = the site name | Reset, timeout, or certificate error — including a poisoned IP serving the wrong certificate |
| `http` | One `GET /` over that same TLS connection | No response, or a blockpage status/body |

TLS is verified on purpose: a browser checks certificates, so a
handshake that only works unverified is not a working site.

## Verdicts

| Verdict | Meaning |
|---|---|
| `reachable` | An HTTP response came back and it is not a blockpage. A 404 or 500 still counts — the path works, the server answered. |
| `blocked_at_dns` | The name did not resolve. (A poisoned answer still counts as a DNS success — the later stages then show where the poisoned path dies.) |
| `blocked_at_tcp` | DNS answered, the TCP connect failed. |
| `blocked_at_tls` | TCP connected, the TLS handshake failed. |
| `blocked_at_http` | TLS completed, but no HTTP response, or status 403 / 451, or a blockpage marker in the first bytes of the body. |

## Blockpage rule

A site is suspected of serving a blockpage when the status is 403 or
451, or when the first bytes of the body contain one of: "access
denied", "this site has been blocked", "this page has been blocked",
"content filtering", "web filtering", "blocked by". Only the marker
name is stored in the profile — never page content.

## Reading a result

`youtube.com: blocked_at_tls` next to `example.com: reachable (200)`
on the same network is the classic SNI-filtering signature, now
confirmed end-to-end the way a browser would see it. If *every* site,
controls included, fails at TLS with a certificate error, check the
local CA certificates first (`ca-certificates` on Termux/Linux) —
without them no verified handshake can succeed anywhere.

## Scoring

The web group adds no sub-score. It is evidence — like the SNI matrix
— for the recipe engine and for the human reading the report.

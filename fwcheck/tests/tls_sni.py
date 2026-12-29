"""Group: TLS and SNI reaction matrix.

Idea: hold the destination constant — one control IP that happily serves
TLS for many names — and vary only the SNI in the ClientHello. If an
allowed name completes the handshake while a blocked name is reset at
the same IP, the middlebox is reading SNI. The reaction *shape* matters:
an instant RST, a silent timeout and a completed-but-wrong handshake are
three different censors.

Probes (all to the control IP, port 443):
  * allowed SNI  — control: must succeed, or TLS itself is broken here
  * blocked SNI  — names filtered on the target network
  * random SNI   — a name that exists nowhere: separates "this name is
                   banned" from "any unfamiliar name is banned"
  * no SNI       — separates SNI filtering from IP/port filtering

Standard library only. Certificate *trust* is not verified — we measure
whether the handshake completes, which is the censorship question.
"""

import secrets
import socket
import ssl
import string
import time

GROUP = {"id": "tls", "title": "TLS and SNI"}

CONTROL_IP = "1.1.1.1"  # Cloudflare anycast; serves TLS for many names
PORT = 443
TIMEOUT = 5.0

ALLOWED_SNI = ["one.one.one.one", "www.cloudflare.com"]
BLOCKED_SNI = ["youtube.com", "instagram.com", "x.com", "telegram.org"]


def _random_sni():
    label = "".join(secrets.choice(string.ascii_lowercase) for _ in range(10))
    return f"nx-{label}.example"


def probe_sni(ip, sni, log):
    """One TLS handshake. Outcome is the measurement; never raises."""
    ctx = ssl._create_unverified_context()
    started = time.perf_counter()
    try:
        with socket.create_connection((ip, PORT), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                version = tls.version()
                cipher = tls.cipher()[0] if tls.cipher() else None
        rtt = round((time.perf_counter() - started) * 1000, 1)
        log.info(f"tls sni={sni!r}: ok rtt={rtt}ms version={version} cipher={cipher}")
        return {"outcome": "ok", "rtt_ms": rtt, "tls_version": version, "cipher": cipher}
    except ConnectionResetError:
        log.info(f"tls sni={sni!r}: RESET")
        return {"outcome": "reset", "rtt_ms": None}
    except (socket.timeout, TimeoutError):
        log.info(f"tls sni={sni!r}: TIMEOUT (silent drop)")
        return {"outcome": "timeout", "rtt_ms": None}
    except ConnectionRefusedError:
        log.info(f"tls sni={sni!r}: REFUSED")
        return {"outcome": "refused", "rtt_ms": None}
    except ssl.SSLError as exc:
        log.info(f"tls sni={sni!r}: TLS_ERROR {type(exc).__name__}")
        return {"outcome": "tls_error", "rtt_ms": None, "error": type(exc).__name__}
    except OSError as exc:
        log.info(f"tls sni={sni!r}: ERROR {type(exc).__name__}")
        return {"outcome": "error", "rtt_ms": None, "error": type(exc).__name__}


def run(ctx):
    """Quick mode (ctx.quick): 2 allowed + 2 blocked names + random;
    the no-SNI probe is skipped. Same summary shape (none_outcome None)."""
    log = ctx.log
    quick = getattr(ctx, "quick", False)
    # Both allowed names in every tier: one.one.one.one itself is
    # filtered on some networks (field run 2026-12-27: reset in 5/5
    # runs), and a dead control must not read as "TLS is dead".
    allowed = ALLOWED_SNI
    blocked_names = BLOCKED_SNI[:2] if quick else BLOCKED_SNI
    # v0.9.4 deep: 3 samples per name; the recorded outcome is the
    # majority, so one transient reset cannot flip the matrix.
    samples = 1 if quick else 3
    def repeated(sni):
        outcomes = [probe_sni(CONTROL_IP, sni, log) for _ in range(samples)]
        counts = {}
        for o in outcomes:
            counts[o["outcome"]] = counts.get(o["outcome"], 0) + 1
        best = max(counts, key=counts.get)
        chosen = next(o for o in outcomes if o["outcome"] == best)
        return dict(chosen, samples=[o["outcome"] for o in outcomes])
    probes = {}
    for sni in allowed:
        probes[sni] = dict(repeated(sni), kind="allowed")
    for sni in blocked_names:
        probes[sni] = dict(repeated(sni), kind="blocked")
    probes["<random>"] = dict(repeated(_random_sni()), kind="random")
    if not quick:
        probes["<none>"] = dict(repeated(None), kind="none")

    blocked = [p for p in probes.values() if p["kind"] == "blocked"]
    summary = {
        "allowed_ok": any(p["outcome"] == "ok" for p in probes.values() if p["kind"] == "allowed"),
        "blocked_ok": sum(1 for p in blocked if p["outcome"] == "ok"),
        "blocked_reset": sum(1 for p in blocked if p["outcome"] == "reset"),
        "blocked_timeout": sum(1 for p in blocked if p["outcome"] == "timeout"),
        "random_outcome": probes["<random>"]["outcome"],
        "none_outcome": probes["<none>"]["outcome"] if "<none>" in probes else None,
    }
    log.info(f"tls summary: {summary}")
    return {"control": {"ip": CONTROL_IP, "port": PORT}, "probes": probes, "summary": summary}

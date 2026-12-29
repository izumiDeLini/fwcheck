"""Group: staged web connectivity (DNS -> TCP -> TLS -> HTTP, per site).

Idea: the other groups test one plane at a time. A real browser does all
four in a row, and a censor can stop it at any of them. This group walks
each site through the same four stages on one connection and records
exactly where it stops — so "youtube.com does not load" becomes
"DNS answers (poisoned), TCP connects, TLS is reset", which is a
diagnosis, not a shrug.

The stages, per site:
  * dns  — resolve the name with the system resolver (what a browser
           does); a poisoned answer is recorded, not hidden.
  * tcp  — connect to the first resolved address on port 443.
  * tls  — a verified TLS handshake with SNI = the site name. Verified
           on purpose: a browser checks certificates, so a handshake
           that only works unverified is not a working site. A poisoned
           IP serving the wrong certificate fails here, visibly.
  * http — one GET / over that same TLS connection; the status code and
           a blockpage check on the first bytes of the body.

Verdict per site (see classify): reachable means an HTTP response came
back and it is not a blockpage status; anything else names the stage
that stopped it. A 404/500 still counts as reachable — the path works,
the server answered.

Standard library only. No body text is stored: the blockpage check keeps
only the name of the marker that matched, never the page content.
"""

import socket
import ssl
import time

from .. import __version__
from .dns_checks import CANARY_BLOCKED, CANARY_CONTROL, _is_poisoned

GROUP = {"id": "web", "title": "Staged web connectivity"}

PORT = 443
TIMEOUT = 5.0
MAX_BODY_PEEK = 8192

# Blockpage markers, matched case-insensitively against the first bytes
# of the body. Only the marker name is stored, never page content.
BLOCKPAGE_MARKERS = (
    "access denied",
    "this site has been blocked",
    "this page has been blocked",
    "content filtering",
    "web filtering",
    "blocked by",
)
BLOCKPAGE_STATUSES = (403, 451)

SITES = list(CANARY_CONTROL) + list(CANARY_BLOCKED)


def _stage(outcome, rtt_ms=None, error=None, **extra):
    stage = {"outcome": outcome, "rtt_ms": rtt_ms}
    if error is not None:
        stage["error"] = error
    stage.update(extra)
    return stage


def _parse_status(head):
    """Status code from the first line of an HTTP response, or None."""
    try:
        line = head.split(b"\r\n", 1)[0].decode("iso-8859-1")
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("HTTP/"):
            return int(parts[1])
    except (ValueError, IndexError):
        return None
    return None


def _blockpage_marker(body):
    """Name of the first blockpage marker found in body bytes, or None."""
    lowered = body.lower()
    for marker in BLOCKPAGE_MARKERS:
        if marker.encode() in lowered:
            return marker
    return None


def classify(stages):
    """Verdict for one site, from its four stage results."""
    if stages["dns"]["outcome"] != "ok":
        return "blocked_at_dns"
    if stages["tcp"]["outcome"] != "ok":
        return "blocked_at_tcp"
    if stages["tls"]["outcome"] != "ok":
        # A missing local trust anchor is this machine's certificate
        # store, not the firewall: the handshake reached a real
        # certificate Python could not chain locally (field report
        # 2026-12-24, example.com on Windows). Inconclusive, never
        # counted as blocked. Other certificate failures (expired,
        # wrong host, self-signed) can be interception and stay
        # blocked_at_tls.
        tls = stages["tls"]
        if (tls.get("error") == "SSLCertVerificationError"
                and "unable to get local issuer certificate"
                in (tls.get("detail") or "")):
            return "inconclusive_local_cert"
        return "blocked_at_tls"
    http = stages["http"]
    if http["outcome"] != "ok":
        return "blocked_at_http"
    status = http.get("status")
    if status in BLOCKPAGE_STATUSES or http.get("blockpage_marker"):
        return "blocked_at_http"
    if status is not None:
        return "reachable"
    return "blocked_at_http"


def check_site(host, log, port=PORT, path="/", timeout=TIMEOUT, ssl_context=None):
    """Walk one site through DNS -> TCP -> TLS -> HTTP. Never raises.

    ssl_context is a test hook only: callers pass None in production and
    the verified default context is used.
    """
    stages = {}

    # Stage 1: DNS, via the system resolver, as a browser would.
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        ips = sorted({info[4][0] for info in infos})
        rtt = round((time.perf_counter() - started) * 1000, 1)
        stages["dns"] = _stage("ok", rtt, ips=ips, poisoned=_is_poisoned(ips))
        log.info(f"web {host}: dns ok ips={ips} poisoned={_is_poisoned(ips)} rtt={rtt}ms")
    except OSError as exc:
        stages["dns"] = _stage("error", None, type(exc).__name__)
        log.info(f"web {host}: dns FAIL {type(exc).__name__}")
        return {"stages": stages, "verdict": classify(stages)}

    # Stage 2: TCP to the first resolved address.
    ip = ips[0]
    started = time.perf_counter()
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except ConnectionResetError:
        stages["tcp"] = _stage("reset")
        log.info(f"web {host}: tcp RESET")
        return {"stages": stages, "verdict": classify(stages)}
    except (socket.timeout, TimeoutError):
        stages["tcp"] = _stage("timeout")
        log.info(f"web {host}: tcp TIMEOUT")
        return {"stages": stages, "verdict": classify(stages)}
    except OSError as exc:
        stages["tcp"] = _stage("error", None, type(exc).__name__)
        log.info(f"web {host}: tcp FAIL {type(exc).__name__}")
        return {"stages": stages, "verdict": classify(stages)}
    rtt = round((time.perf_counter() - started) * 1000, 1)
    stages["tcp"] = _stage("ok", rtt, ip=ip)
    log.info(f"web {host}: tcp ok ip={ip} rtt={rtt}ms")

    # Stage 3: verified TLS handshake, SNI = the site name.
    ctx = ssl_context or ssl.create_default_context()
    started = time.perf_counter()
    try:
        tls_sock = ctx.wrap_socket(raw, server_hostname=host)
    except ssl.SSLError as exc:
        raw.close()
        stages["tls"] = _stage("tls_error", None, type(exc).__name__, detail=str(exc)[:120])
        log.info(f"web {host}: tls FAIL {type(exc).__name__}: {str(exc)[:80]}")
        return {"stages": stages, "verdict": classify(stages)}
    except OSError as exc:
        raw.close()
        stages["tls"] = _stage("error", None, type(exc).__name__)
        log.info(f"web {host}: tls FAIL {type(exc).__name__}")
        return {"stages": stages, "verdict": classify(stages)}
    rtt = round((time.perf_counter() - started) * 1000, 1)
    version = tls_sock.version()
    cipher = tls_sock.cipher()[0] if tls_sock.cipher() else None
    stages["tls"] = _stage("ok", rtt, tls_version=version, cipher=cipher)
    log.info(f"web {host}: tls ok version={version} cipher={cipher} rtt={rtt}ms")

    # Stage 4: one GET over the same TLS connection.
    started = time.perf_counter()
    try:
        tls_sock.settimeout(timeout)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: fwcheck/{__version__}\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        tls_sock.sendall(request)
        data = b""
        while len(data) < MAX_BODY_PEEK:
            try:
                chunk = tls_sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if b"\r\n\r\n" in data and len(data) > 4096:
                break
        rtt = round((time.perf_counter() - started) * 1000, 1)
        status = _parse_status(data)
        marker = _blockpage_marker(data)
        stages["http"] = _stage("ok", rtt, status=status, blockpage_marker=marker)
        log.info(f"web {host}: http status={status} blockpage={marker} rtt={rtt}ms")
    except OSError as exc:
        stages["http"] = _stage("error", None, type(exc).__name__)
        log.info(f"web {host}: http FAIL {type(exc).__name__}")
    finally:
        tls_sock.close()

    return {"stages": stages, "verdict": classify(stages)}


def run(ctx):
    """Sites come from ctx.sites when set — a list of hosts or
    (host, port) tuples (manual test, or the quick tier's own list) —
    else the default SITES. Keys are "host", or "host:port" for a
    non-443 port, so two ports of one host stay distinct."""
    log = ctx.log
    targets = getattr(ctx, "sites", None)
    sites = {}
    if targets is None:
        for host in SITES:
            sites[host] = check_site(host, log)
    else:
        for target in targets:
            host, port = target if isinstance(target, tuple) else (target, PORT)
            key = host if port == PORT else f"{host}:{port}"
            sites[key] = check_site(host, log, port=port)
    by_verdict = {}
    for result in sites.values():
        by_verdict[result["verdict"]] = by_verdict.get(result["verdict"], 0) + 1
    summary = {
        "reachable": by_verdict.get("reachable", 0),
        "blocked": {k: v for k, v in by_verdict.items()
                    if k not in ("reachable", "inconclusive_local_cert")},
        "inconclusive": by_verdict.get("inconclusive_local_cert", 0),
        "control_reachable": sum(
            1 for h in CANARY_CONTROL
            if h in sites and sites[h]["verdict"] == "reachable"
        ),
        "blocked_reachable": sum(
            1 for h in CANARY_BLOCKED
            if h in sites and sites[h]["verdict"] == "reachable"
        ),
    }
    log.info(f"web summary: {summary}")
    return {"sites": sites, "summary": summary}

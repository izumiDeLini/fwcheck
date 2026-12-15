"""Group: control server (measurements against your configured server).

The other groups measure against third-party endpoints (public DNS,
Cloudflare's speed host, canary sites). Those are good controls, but a
slow or dead third party looks exactly like a filtered network — the
measurement cannot tell the two apart. This group measures against the
fwcheck control server, a host the user runs themselves, so both ends of the
measurement are known: if something fails here, it failed on the path
between the user and their server, not at an unknown third party.

The server caps every response. See
docs/control-server.md for the endpoints and the deployment.

There is no built-in default server: the group runs only when the
user saved a My server or passed --server-url (self-hosted). A server that does not answer is a result, never a crash:
the group reports unreachable and the scan goes on.

Stall measurement (v0.6.1): on a filtered path a bulk transfer can
stall *after* the headers arrive — the server answers, the body never
comes, and a flat timeout says nothing about where it stopped. So the
transfers are staged and every read/send is timed:

- download: a 200 KB step first, then the 2 MB step only if the first
  one completed. Each step records time-to-headers, time-to-first-body-
  byte, per-second received bytes, and — when a read times out — the
  exact stall point (bytes received, time of the last byte).
- upload: a 50 KB step first, then the 300 KB step. The body is sent
  in chunks over http.client (urllib cannot report partial sends), so
  a stalled send records how many bytes actually left the client and
  whether the stall was while sending or while waiting for the answer.

A stalled transfer reports "stalled after X bytes", never just a bare
timeout. READ_TIMEOUT (5 s per read/send) is the stall threshold: a
live flow that goes quiet for longer than that is a stall for the
purpose of this measurement.
"""

import http.client
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import __version__

GROUP = {"id": "server", "title": "Control server"}

DEFAULT_URL = None  # no built-in server; user sets My server
PAGE_MARKER = "fwcheck control server"
DOWN_BYTES = 5_000_000  # v0.9.4 deep
DOWN_SMALL = 200_000
UP_BYTES = 1_000_000  # v0.9.4 deep
UP_SMALL = 50_000
CHUNK = 65536
SEND_CHUNK = 16384
TIMEOUT = 10.0
READ_TIMEOUT = 5.0


def _headers():
    return {"User-Agent": f"fwcheck/{__version__}"}


def _error_name(exc):
    # socket.timeout only became an alias of TimeoutError in Python 3.10;
    # on 3.9 its type name is "timeout". Report one stable name.
    name = type(exc).__name__
    return "TimeoutError" if name == "timeout" else name


def _mbps(nbytes, seconds):
    if not seconds:
        return None
    return round(nbytes * 8 / seconds / 1_000_000, 3)


def _fetch(base, path, log, data=None, timeout=TIMEOUT):
    """One request to the control server. Returns (status, body, error).

    Never raises: a dead endpoint is the measurement.
    """
    url = base.rstrip("/") + path
    req = urllib.request.Request(url, data=data, headers=_headers())
    if data is not None:
        req.add_header("Content-Type", "application/octet-stream")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), None
    except urllib.error.HTTPError as exc:
        return exc.code, b"", _error_name(exc)
    except Exception as exc:  # timeout, reset, refused, DNS failure...
        return None, b"", _error_name(exc)


def _json_body(body):
    try:
        return json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def health_check(base, log):
    """GET /health: is this our server, and is it alive?"""
    status, body, error = _fetch(base, "/health", log)
    obj = _json_body(body) if status == 200 else None
    ok = status == 200 and isinstance(obj, dict) and obj.get("status") == "ok"
    result = {"ok": ok, "status": status, "version": obj.get("version") if obj else None,
              "error": error}
    log.info(f"server health: {result}")
    return result


def page_check(base, log):
    """GET /: does the reference page load, with the expected marker?"""
    status, body, error = _fetch(base, "/", log)
    marker = PAGE_MARKER.encode() in body if body else False
    result = {"status": status, "marker": marker, "error": error}
    log.info(f"server page: status={status} marker={marker} error={error}")
    return result


def _download_once(base, log, nbytes, timeout=READ_TIMEOUT):
    """One staged download step. Returns the step's own result dict."""
    started = time.perf_counter()
    got = 0
    max_gap = 0.0
    per_second = []
    bucket_start = started
    bucket_bytes = 0
    error = None
    status = None
    t_headers = None
    t_first_byte = None
    last_byte_at = None
    try:
        req = urllib.request.Request(
            f"{base.rstrip('/')}/dl?bytes={nbytes}", headers=_headers()
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            t_headers = round(time.perf_counter() - started, 2)
            # read1, not read: read(CHUNK) waits for a full chunk, so a
            # slow-but-alive flow — or a drip that stops at 5 KB — would
            # look like zero bytes. read1 returns whatever has arrived.
            read = getattr(resp, "read1", None) or resp.read
            while got < nbytes:
                t0 = time.perf_counter()
                chunk = read(CHUNK)
                t1 = time.perf_counter()
                if not chunk:
                    break
                if t_first_byte is None:
                    t_first_byte = round(t1 - started, 2)
                last_byte_at = round(t1 - started, 2)
                max_gap = max(max_gap, t1 - t0)
                got += len(chunk)
                bucket_bytes += len(chunk)
                if t1 - bucket_start >= 1.0:
                    per_second.append(bucket_bytes)
                    bucket_start = t1
                    bucket_bytes = 0
    except Exception as exc:  # a dead flow is the measurement
        error = _error_name(exc)
    if bucket_bytes:
        per_second.append(bucket_bytes)
    duration = round(time.perf_counter() - started, 2)
    # Stalled = the headers arrived but the body stopped short. A
    # failure before the headers (connect/refused/DNS) is not a stall,
    # it is an unreachable endpoint.
    stalled = status is not None and got < nbytes
    result = {
        "requested_bytes": nbytes,
        "received_bytes": got,
        "complete": got >= nbytes,
        "duration_s": duration,
        "mbps": _mbps(got, duration),
        "max_gap_s": round(max_gap, 2),
        "per_second_bytes": per_second[:30],
        "status": status,
        "error": error,
        "stalled": stalled,
        "stalled_after_bytes": got if stalled else None,
        "stalled_stage": "body" if stalled else None,
        "time_to_headers_s": t_headers,
        "time_to_first_byte_s": t_first_byte,
        "last_byte_at_s": last_byte_at,
    }
    log.info(f"server download step: {result}")
    return result


def download_test(base, log, nbytes=DOWN_BYTES):
    """Staged download: a small step first, the full step only if it lands.

    The top level summarises the largest step attempted; ``steps`` holds
    every step. When the small step stalls, the full step is skipped —
    re-requesting the bulk transfer would only repeat the same stall.
    """
    small = min(nbytes, DOWN_SMALL)
    steps = [_download_once(base, log, small)]
    if small < nbytes and steps[0]["complete"]:
        steps.append(_download_once(base, log, nbytes))
    main = steps[-1]
    duration = round(sum(s["duration_s"] for s in steps), 2)
    result = dict(main)
    result["requested_bytes"] = nbytes
    result["duration_s"] = duration
    result["mbps"] = _mbps(main["received_bytes"], duration)
    result["steps"] = steps
    log.info(f"server download: {result}")
    return result


def _post_once(base, path, nbytes, log, timeout=READ_TIMEOUT, sndbuf=None):
    """One staged upload step, sent in chunks over http.client.

    urllib sends a body in one call and cannot say how much left the
    client before a stall; http.client lets us count every chunk. The
    upload therefore bypasses any proxy environment urllib would use —
    the measurement is the direct path to the server.
    """
    parsed = urllib.parse.urlparse(base)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    started = time.perf_counter()
    sent = 0
    per_second = []
    bucket_start = started
    bucket_bytes = 0
    error = None
    status = None
    t_headers = None
    t_first_byte = None
    last_byte_at = None
    stalled_stage = None
    received = None
    body = b"u" * SEND_CHUNK
    conn = None
    try:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.connect()
        conn.sock.settimeout(timeout)
        if sndbuf is not None:
            import socket

            conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sndbuf)
        conn.putrequest("POST", path)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(nbytes))
        for key, value in _headers().items():
            conn.putheader(key, value)
        conn.endheaders()
        while sent < nbytes:
            take = min(SEND_CHUNK, nbytes - sent)
            t0 = time.perf_counter()
            conn.send(body[:take])
            t1 = time.perf_counter()
            sent += take
            last_byte_at = round(t1 - started, 2)
            bucket_bytes += take
            if t1 - bucket_start >= 1.0:
                per_second.append(bucket_bytes)
                bucket_start = t1
                bucket_bytes = 0
        resp = conn.getresponse()
        status = resp.status
        t_headers = round(time.perf_counter() - started, 2)
        raw = resp.read()
        t_first_byte = round(time.perf_counter() - started, 2)
        obj = _json_body(raw) if status == 200 else None
        received = obj.get("received") if isinstance(obj, dict) else None
    except Exception as exc:
        error = _error_name(exc)
        if sent < nbytes:
            stalled_stage = "send"
        else:
            # Every byte left the client; the stall is on the way back
            # (waiting for the headers, or reading the answer body).
            stalled_stage = "response"
    finally:
        if conn is not None:
            conn.close()
    if bucket_bytes:
        per_second.append(bucket_bytes)
    duration = round(time.perf_counter() - started, 2)
    stalled = stalled_stage is not None
    result = {
        "sent_bytes": sent,
        "received_bytes": received,
        "complete": received == nbytes,
        "duration_s": duration,
        "mbps": _mbps(sent, duration),
        "status": status,
        "error": error,
        "stalled": stalled,
        "stalled_after_bytes": sent if stalled else None,
        "stalled_stage": stalled_stage,
        "time_to_headers_s": t_headers,
        "time_to_first_byte_s": t_first_byte,
        "last_byte_at_s": last_byte_at,
        "per_second_bytes": per_second[:30],
    }
    log.info(f"server upload step: {result}")
    return result


def upload_test(base, log, nbytes=UP_BYTES, small=UP_SMALL, sndbuf=None):
    """Staged upload: a 50 KB step first, the full step only if it lands.

    Same shape as download_test: the top level summarises the largest
    step attempted, ``steps`` holds every step.
    """
    small_n = min(nbytes, small)
    steps = [_post_once(base, "/up", small_n, log, sndbuf=sndbuf)]
    if small_n < nbytes and steps[0]["complete"]:
        steps.append(_post_once(base, "/up", nbytes, log, sndbuf=sndbuf))
    main = steps[-1]
    duration = round(sum(s["duration_s"] for s in steps), 2)
    result = dict(main)
    result["duration_s"] = duration
    result["mbps"] = _mbps(main["sent_bytes"], duration)
    result["steps"] = steps
    log.info(f"server upload: {result}")
    return result


def tls_check(base, log):
    """GET /tls: what the server saw of our handshake.

    Over plain HTTP there is no handshake to report, so the fields are
    None and the endpoint records an error — that is expected, not a
    failure of the group.
    """
    status, body, error = _fetch(base, "/tls", log)
    obj = _json_body(body) if status == 200 else None
    result = {
        "tls_version": obj.get("tls_version") if isinstance(obj, dict) else None,
        "cipher": obj.get("cipher") if isinstance(obj, dict) else None,
        "status": status,
        "error": error,
    }
    log.info(f"server tls: {result}")
    return result


def _valid_base_url(url):
    if not isinstance(url, str):
        return False
    return url.startswith("http://") or url.startswith("https://")


def run(ctx):
    log = ctx.log
    base = getattr(ctx, "server_url", None) or DEFAULT_URL
    if not _valid_base_url(base):
        log.info(f"server: invalid --server-url {base!r}, not attempting")
        return {
            "reachable": False,
            "health_ok": False,
            "page_status": None,
            "download": None,
            "upload": None,
            "tls": None,
            "error": "invalid server URL",
        }

    health = health_check(base, log)
    if not health["ok"]:
        log.info("server: health failed, skipping the rest")
        return {
            "reachable": False,
            "health_ok": False,
            "page_status": None,
            "download": None,
            "upload": None,
            "tls": None,
            "error": health["error"] or f"health HTTP {health['status']}",
        }

    page = page_check(base, log)
    if getattr(ctx, "quick", False):
        # Light mode for the quick tier: liveness, page and TLS only.
        # The transfers are the slow part on a filtered path, and the
        # quick tier already measures throughput against Cloudflare.
        download = None
        upload = None
    else:
        download = download_test(base, log)
        upload = upload_test(base, log)
    tls = tls_check(base, log)

    page_ok = page["status"] == 200 and page["marker"]
    error = None
    if not page_ok:
        error = "unexpected reference page" if page["status"] == 200 else (
            page["error"] or f"page HTTP {page['status']}"
        )
    result = {
        "reachable": health["ok"] and page_ok,
        "health_ok": health["ok"],
        "page_status": page["status"],
        "download": download,
        "upload": upload,
        "tls": tls,
        "error": error,
    }
    log.info(f"server summary: reachable={result['reachable']} error={error}")
    return result

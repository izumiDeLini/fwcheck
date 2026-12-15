"""Group (deep only, v0.10.0): expert diagnostics.

Staged connection probe that records *where* a connection dies —
DNS, TCP connect, TLS ClientHello/handshake, first application
data, then N small application writes — counting application
steps and bytes before a reset/timeout. This surfaces packet-count
style DPI limits (field example, Iran: connections killed after
~6 packets) without raw sockets or admin rights.

Honesty label: without raw capture we count application steps
(writes/reads we performed), not wire packets. Each step is at
least one packet, so "died at step N" is a lower bound on the
packet count, never an exact packet count. The result says so.

Also: DNS-tunnel evidence (a long-label TXT-style query answered
over UDP/53) and ICMP evidence (system ping, when available) so
the emergency-only methods score from measurement, not hope.
"""

import shutil
import socket
import ssl
import struct
import subprocess
import time

GROUP = {"id": "expert", "title": "Expert diagnostics (deep)"}

TIMEOUT = 4.0
TARGET_HOST = "www.google.com"
TARGET_PORT = 443
APP_WRITES = 12  # small writes after handshake; a 6-packet kill lands inside


def classify_death(steps_completed, died_at, error):
    """Pure verdict for a staged probe (unit-tested, no network).

    Returns (suspected_packet_limit, explanation). A death within
    the first few application steps after a completed handshake,
    by reset, is the packet-count-limit signature; a timeout is
    inconclusive (loss looks the same)."""
    if died_at is None:
        return False, "connection survived all staged steps"
    if error == "reset" and steps_completed <= 8:
        return True, (
            f"reset after {steps_completed} application steps "
            "(lower bound on packets): consistent with a "
            "packet-count DPI limit")
    if error == "timeout":
        return False, (
            f"timed out at {died_at} after {steps_completed} steps: "
            "inconclusive — packet loss looks identical")
    return False, f"died at {died_at} ({error}) after {steps_completed} steps"


def _err_name(exc):
    if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
        return "reset"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    return type(exc).__name__


def staged_probe(host=TARGET_HOST, port=TARGET_PORT, timeout=TIMEOUT,
                 log=None):
    """Walk DNS -> TCP -> TLS -> first data -> N writes, recording
    the step where the connection dies. Never raises."""
    steps = []
    sent = received = 0

    def record(name, ok, detail=None, error=None):
        steps.append({"step": name, "ok": ok, "detail": detail,
                      "error": error, "bytes_sent": sent,
                      "bytes_received": received})
        return ok

    # 1. DNS
    try:
        ip = socket.gethostbyname(host)
        record("dns", True, ip)
    except OSError as exc:
        record("dns", False, error=_err_name(exc))
        return _finish(steps, "dns", _err_name(exc), sent, received)
    # 2. TCP connect
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, port))
        record("tcp_connect", True)
    except OSError as exc:
        record("tcp_connect", False, error=_err_name(exc))
        raw.close()
        return _finish(steps, "tcp_connect", _err_name(exc), sent, received)
    # 3. TLS handshake (ClientHello -> ServerHello .. Finished)
    ctx = ssl.create_default_context()
    try:
        sock = ctx.wrap_socket(raw, server_hostname=host)
        record("tls_handshake", True,
               f"{sock.version()} {sock.cipher()[0] if sock.cipher() else ''}".strip())
    except (OSError, ssl.SSLError) as exc:
        record("tls_handshake", False, error=_err_name(exc))
        raw.close()
        return _finish(steps, "tls_handshake", _err_name(exc), sent, received)
    sock.settimeout(timeout)
    # 4. First application data: a real HTTP request head.
    request = (f"GET / HTTP/1.1\r\nHost: {host}\r\n"
               "User-Agent: fwcheck\r\nConnection: close\r\n\r\n").encode()
    try:
        sock.sendall(request)
        sent += len(request)
        record("first_data_sent", True, f"{len(request)} B")
        data = sock.recv(4096)
        received += len(data)
        if not data:
            record("first_data_received", False, error="closed")
            sock.close()
            return _finish(steps, "first_data_received", "closed",
                           sent, received)
        record("first_data_received", True, f"{len(data)} B")
    except (OSError, ssl.SSLError) as exc:
        record("first_data", False, error=_err_name(exc))
        sock.close()
        return _finish(steps, "first_data", _err_name(exc), sent, received)
    # 5. N small writes on a second connection would need a server
    # that tolerates pipelining; instead count further reads of the
    # response body as steps — each read is >=1 packet received.
    # A packet-count kill mid-transfer shows up as a reset here.
    reads = 0
    try:
        while reads < APP_WRITES:
            data = sock.recv(4096)
            if not data:
                record(f"body_read_{reads + 1}", True, "clean EOF")
                break
            received += len(data)
            reads += 1
            record(f"body_read_{reads}", True, f"{len(data)} B")
    except (OSError, ssl.SSLError) as exc:
        record(f"body_read_{reads + 1}", False, error=_err_name(exc))
        sock.close()
        return _finish(steps, f"body_read_{reads + 1}", _err_name(exc),
                       sent, received)
    sock.close()
    return _finish(steps, None, None, sent, received)


def _finish(steps, died_at, error, sent, received):
    completed = sum(1 for s in steps if s["ok"])
    suspected, explanation = classify_death(completed, died_at, error)
    return {
        "steps": steps,
        "steps_completed": completed,
        "died_at": died_at,
        "error": error,
        "bytes_sent": sent,
        "bytes_received": received,
        "suspected_packet_limit": suspected,
        "explanation": explanation,
        "counting": ("application steps (writes/reads performed), "
                     "not wire packets; each step is >=1 packet, so "
                     "the step count is a lower bound"),
    }


def dns_tunnel_probe(resolver="1.1.1.1", timeout=3.0):
    """Long-label query over UDP/53: can data-shaped DNS get through?

    Sends a TXT query for a long random-looking label under
    example.com. Any well-formed DNS answer (even NXDOMAIN) proves
    the query and reply both crossed — the channel a DNS tunnel
    needs. No tunnel is established; this is channel evidence."""
    label = "fwcheckprobe" + "a" * 40
    qname = f"{label}.example.com"
    tid = 0x4657
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = b"".join(
        bytes([len(part)]) + part.encode() for part in qname.split("."))
    question += b"\x00" + struct.pack(">HH", 16, 1)  # TXT, IN
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.sendto(header + question, (resolver, 53))
        data, _ = sock.recvfrom(4096)
        ok = len(data) >= 12 and struct.unpack(">H", data[:2])[0] == tid
        return {"ok": ok, "resolver": resolver,
                "query_bytes": len(header + question),
                "reply_bytes": len(data),
                "rtt_ms": round((time.perf_counter() - started) * 1000, 1)}
    except OSError as exc:
        return {"ok": False, "resolver": resolver, "error": _err_name(exc)}
    finally:
        sock.close()


def icmp_probe(target="1.1.1.1", count=4):
    """ICMP echo via the system ping (no raw socket, no admin).

    Evidence for the ICMP-tunnel row: replies prove echo traffic
    crosses; payload-carrying is not tested and not claimed."""
    ping = shutil.which("ping")
    if not ping:
        return {"ok": None, "error": "ping binary not available"}
    # Windows ping flags differ; -n count there, -c elsewhere.
    import platform
    flag = "-n" if platform.system() == "Windows" else "-c"
    try:
        proc = subprocess.run(
            [ping, flag, str(count), "-W", "2", target]
            if flag == "-c" else [ping, flag, str(count), target],
            capture_output=True, text=True, timeout=count * 3 + 5)
        out = proc.stdout or ""
        received = None
        for token in out.replace(",", " ").split():
            if token.isdigit():
                pass
        # Parse "4 received" / "Received = 4" style summaries.
        import re
        m = re.search(r"(\d+)\s+(?:packets\s+)?received", out)
        if not m:
            m = re.search(r"Received\s*=\s*(\d+)", out)
        if m:
            received = int(m.group(1))
        return {"ok": bool(received), "target": target,
                "sent": count, "received": received}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "target": target, "error": type(exc).__name__}


def run(ctx):
    log = ctx.log
    staged = staged_probe(log=log)
    dns_t = dns_tunnel_probe()
    icmp = icmp_probe()
    summary = {
        "died_at": staged["died_at"],
        "steps_completed": staged["steps_completed"],
        "suspected_packet_limit": staged["suspected_packet_limit"],
        "dns_tunnel_channel_ok": bool(dns_t.get("ok")),
        "icmp_ok": icmp.get("ok"),
    }
    log.info(f"expert summary: {summary}")
    return {"staged": staged, "dns_tunnel": dns_t, "icmp": icmp,
            "summary": summary}

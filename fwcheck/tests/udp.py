"""Group: UDP and QUIC liveness.

Whole transport families live or die with UDP. Two independent signals:

  * STUN binding requests to public STUN servers — a reply proves
    generic UDP egress works at all, on a non-53 port.
  * A QUIC version-negotiation trigger to UDP/443: a long-header packet
    carrying a reserved "grease" version. Any QUIC server must answer
    with a Version Negotiation packet if it can parse the header — so a
    reply proves the QUIC path is alive, and silence means UDP/443 is
    dropped or blocked (or the endpoint is not QUIC; two independent
    endpoints are tried).

Standard library only.
"""

import os
import socket
import struct
import time

GROUP = {"id": "udp", "title": "UDP and QUIC liveness"}

TIMEOUT = 3.0
# Quick (light) mode: same endpoints, one attempt each, no retries,
# shorter per-probe timeout. The quick tier must stay about a minute:
# worst case 2 STUN + 2 QUIC probes x 2.0 s = 8 s, and on a live
# network each probe answers in well under a second.
LIGHT_TIMEOUT = 2.0
STUN_SERVERS = [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478)]
QUIC_HOSTS = [("1.1.1.1", 443), ("8.8.8.8", 443)]
STUN_MAGIC = 0x2112A442


def _stun_request():
    tid = os.urandom(12)
    return struct.pack(">HHI", 0x0001, 0, STUN_MAGIC) + tid, tid


def is_stun_response(data, tid):
    if len(data) < 20:
        return False
    mtype, _mlen, cookie = struct.unpack(">HHI", data[:8])
    return mtype == 0x0101 and cookie == STUN_MAGIC and data[8:20] == tid


def probe_stun(host, port, log, timeout=TIMEOUT):
    try:
        ip = socket.gethostbyname(host)
    except OSError as exc:
        log.info(f"stun {host}: resolve FAIL {type(exc).__name__}")
        return {"ok": False, "error": "resolve"}
    pkt, tid = _stun_request()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.sendto(pkt, (ip, port))
        data, _ = sock.recvfrom(2048)
        ok = is_stun_response(data, tid)
        rtt = round((time.perf_counter() - started) * 1000, 1)
        log.info(f"stun {host}({ip}):{'ok' if ok else 'unexpected-reply'} rtt={rtt}ms")
        return {"ok": ok, "rtt_ms": rtt}
    except OSError as exc:
        log.info(f"stun {host}({ip}): FAIL {type(exc).__name__}")
        return {"ok": False, "error": type(exc).__name__}
    finally:
        sock.close()


def _quic_vn_trigger():
    dcid, scid = os.urandom(8), os.urandom(8)
    pkt = (
        bytes([0xC0])
        + bytes([0x0A, 0x0A, 0x0A, 0x0A])  # reserved grease version
        + bytes([len(dcid)]) + dcid
        + bytes([len(scid)]) + scid
    )
    return pkt.ljust(1200, b"\x00")  # Initial-sized, like a real client's


def is_version_negotiation(data):
    if len(data) < 6 or not (data[0] & 0x80):
        return False
    (version,) = struct.unpack(">I", data[1:5])
    return version == 0


def probe_quic(ip, port, log, timeout=TIMEOUT):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.sendto(_quic_vn_trigger(), (ip, port))
        data, _ = sock.recvfrom(2048)
        rtt = round((time.perf_counter() - started) * 1000, 1)
        vn = is_version_negotiation(data)
        log.info(f"quic {ip}: response vn={vn} rtt={rtt}ms")
        return {"responded": True, "version_negotiation": vn, "rtt_ms": rtt}
    except OSError as exc:
        log.info(f"quic {ip}: FAIL {type(exc).__name__}")
        return {"responded": False, "error": type(exc).__name__}
    finally:
        sock.close()


def run(ctx):
    """Quick mode (ctx.quick): same endpoints, one attempt each, no
    retries, LIGHT_TIMEOUT per probe — the deep scan's group unchanged.
    """
    log = ctx.log
    timeout = LIGHT_TIMEOUT if getattr(ctx, "quick", False) else TIMEOUT
    stun = {f"{h}:{p}": probe_stun(h, p, log, timeout=timeout) for h, p in STUN_SERVERS}
    quic = {ip: probe_quic(ip, port, log, timeout=timeout) for ip, port in QUIC_HOSTS}
    summary = {
        "stun_ok": sum(1 for v in stun.values() if v["ok"]),
        "stun_total": len(stun),
        "quic_responded": any(v["responded"] for v in quic.values()),
        "quic_vn_confirmed": any(v.get("version_negotiation") for v in quic.values()),
    }
    log.info(f"udp summary: {summary}")
    return {"stun": stun, "quic": quic, "summary": summary}

"""Group (deep only, v0.9.4): IPv6 reachability + large-UDP hint.

Honesty labels: IPv6 is reported as measured (UDP DNS reply and/or
TCP connect to a known IPv6 anycast address) or not measured when
the OS has no IPv6. The large-UDP check sends one EDNS DNS query
advertising a 4096-byte buffer and records the reply size: a reply
larger than a classic 1472-byte unfragmented payload proves large
UDP datagrams get through on this path; a small or missing reply is
INCONCLUSIVE (the resolver may simply answer small) — it is a
fragmentation hint, never an MTU measurement.
"""

import socket
import struct
import time

GROUP = {"id": "path", "title": "IPv6 and large UDP (deep)"}
V6_DNS = ("2606:4700:4700::1111", 53)
V6_TCP = ("2606:4700:4700::1111", 443)


def _query(qid, qtype=1, edns=False):
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1 if edns else 0)
    qname = b"\x07example\x03com\x00"
    pkt = header + qname + struct.pack(">HH", qtype, 1)
    if edns:  # OPT RR: root name, type 41, UDP size 4096
        pkt += b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0)
    return pkt


def ipv6_check(log, sock_factory=None, connect=None):
    if not socket.has_ipv6:
        return {"available": False, "os_support": False, "reachable": None,
                "udp_dns_ok": None, "tcp_ok": None,
                "note": "OS reports no IPv6 — not measured"}
    udp_ok, tcp_ok = False, False
    factory = sock_factory or (lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
    try:
        sock = factory(); sock.settimeout(3.0)
        sock.sendto(_query(0xF401), V6_DNS)
        data, _ = sock.recvfrom(4096)
        udp_ok = len(data) >= 2 and data[:2] == struct.pack(">H", 0xF401)
        sock.close()
    except OSError as exc:
        log.info(f"ipv6 udp dns: FAIL {type(exc).__name__}")
    try:
        if connect is not None:
            connect(V6_TCP, 3.0)
        else:
            with socket.create_connection(V6_TCP, timeout=3.0):
                pass
        tcp_ok = True
    except OSError as exc:
        log.info(f"ipv6 tcp: FAIL {type(exc).__name__}")
    # "available" only ever meant the OS has IPv6 sockets; on a
    # network with no IPv6 service that read as "IPv6 works" while
    # every probe failed (field report 2026-12-24). reachable is
    # the measured fact; available stays for old profiles.
    return {"available": True, "os_support": True,
            "reachable": bool(udp_ok or tcp_ok),
            "udp_dns_ok": udp_ok, "tcp_ok": tcp_ok,
            "target": V6_DNS[0]}


def large_udp_hint(log, sock_factory=None):
    factory = sock_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    size = None
    try:
        sock = factory(); sock.settimeout(3.0)
        sock.sendto(_query(0xF402, qtype=16, edns=True), ("1.1.1.1", 53))
        data, _ = sock.recvfrom(8192)
        size = len(data)
        sock.close()
    except OSError as exc:
        log.info(f"large udp hint: FAIL {type(exc).__name__}")
    if size is not None and size > 1472:
        verdict = "large UDP datagrams pass (>1472 B reply received)"
    else:
        verdict = "inconclusive — small/no reply proves nothing about MTU"
    return {"reply_bytes": size, "hint": verdict,
            "note": "fragmentation hint only, not an MTU measurement"}


def run(ctx):
    return {"ipv6": ipv6_check(ctx.log), "large_udp": large_udp_hint(ctx.log)}

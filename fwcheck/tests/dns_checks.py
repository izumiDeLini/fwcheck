"""Group: DNS and name resolution.

What it measures (see docs/tests-reference.md):
  * Does the system resolver return poisoned answers? Iran's injector is
    known to answer from 10.10.34.0/24 — answers in that range are a
    certain sign of DNS injection.
  * Do public resolvers answer cleanly over plain UDP/53 from here?
  * Is encrypted DNS reachable: DoH (HTTPS) and DoT (port 853), and is the
    blocking name-based or IP-based?

Standard library only. Every probe is small and bounded by a timeout.
"""

import ipaddress
import json
import socket
import ssl
import struct
import time
import urllib.request

from .. import net

GROUP = {"id": "dns", "title": "DNS and name resolution"}

TIMEOUT = 3.0
POISON_NET = ipaddress.ip_network("10.10.34.0/24")

# Canary domains: a small, documented set (docs/tests-reference.md).
# Blocked-in-Iran names test injection; control names should resolve anywhere.
CANARY_BLOCKED = ["youtube.com", "instagram.com", "x.com", "telegram.org"]
CANARY_CONTROL = ["example.com", "wikipedia.org", "www.google.com"]
PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "8.8.4.4"]  # v0.9.4 deep comparison set
DOH_ENDPOINTS = [
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/resolve"),
]
DOT_ENDPOINTS = [("1.1.1.1", "cloudflare-dns.com"), ("8.8.8.8", "dns.google")]


# --------------------------------------------------------------------------
# Minimal DNS wire format (RFC 1035), A-record queries only.
# --------------------------------------------------------------------------

def _build_query(domain, qid):
    flags, qd = 0x0100, 1  # RD set
    header = struct.pack(">HHHHHH", qid, flags, qd, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)  # A, IN


def _parse_a_records(packet):
    try:
        qid, flags, qd, an = struct.unpack(">HHHH", packet[:8])
    except struct.error:
        return [], None
    rcode = flags & 0x000F
    off = 12
    for _ in range(qd):  # skip questions
        while packet[off] != 0:
            off += packet[off] + 1
        off += 5
    ips = []
    for _ in range(an):
        if packet[off] & 0xC0 == 0xC0:
            off += 2
        else:
            while packet[off] != 0:
                off += packet[off] + 1
            off += 1
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", packet[off:off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            ips.append(str(ipaddress.IPv4Address(packet[off:off + 4])))
        off += rdlen
    return ips, rcode


def query_udp(server, domain, timeout=TIMEOUT):
    """One A query over UDP/53. Returns (ips, rtt_ms, error)."""
    qid = int.from_bytes(domain.encode()[:2].ljust(2, b"\0"), "big") ^ int(time.time()) & 0xFFFF
    pkt = _build_query(domain, qid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.sendto(pkt, (server, 53))
        data, _ = sock.recvfrom(4096)
    except OSError as exc:
        return [], None, type(exc).__name__
    finally:
        sock.close()
    rtt = round((time.perf_counter() - started) * 1000, 1)
    ips, rcode = _parse_a_records(data)
    if rcode:
        return [], rtt, f"rcode={rcode}"
    return ips, rtt, None


def system_resolvers():
    """Nameservers the OS would use.

    POSIX: /etc/resolv.conf. Android (Termux has no resolv.conf): the
    net.dns1 / net.dns2 system properties. Returns [] when neither source
    exists — the caller then reports the system resolver as unavailable
    instead of inventing one and producing a false verdict.
    """
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            ns = [ln.split()[1] for ln in fh if ln.startswith("nameserver")]
        v4 = [n for n in ns if ":" not in n]
        if v4:
            return v4[:2]
    except OSError:
        pass
    try:
        import subprocess

        found = []
        for prop in ("net.dns1", "net.dns2"):
            val = ""
            for cmd in (["/system/bin/getprop", prop], ["getprop", prop]):
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
                    val = proc.stdout.strip()
                    if val:
                        break
                except OSError:
                    continue
            if val and ":" not in val:
                found.append(val)
        if found:
            return found[:2]
    except Exception:
        pass
    return []


def _is_poisoned(ips):
    return any(ipaddress.IPv4Address(ip) in POISON_NET for ip in ips)


# --------------------------------------------------------------------------
# Encrypted DNS probes
# --------------------------------------------------------------------------

def probe_doh(name, base_url, log):
    url = f"{base_url}?name=example.com&type=A"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    started = time.perf_counter()
    try:
        with net.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode())
        rtt = round((time.perf_counter() - started) * 1000, 1)
        answers = [a["data"] for a in payload.get("Answer", []) if a.get("type") == 1]
        log.info(f"doh {name}: ok rtt={rtt}ms answers={answers}")
        return {"ok": True, "rtt_ms": rtt, "answers": answers}
    except Exception as exc:  # any failure is the measurement
        log.info(f"doh {name}: FAIL {type(exc).__name__}")
        return {"ok": False, "error": type(exc).__name__}


def probe_dot(ip, sni, log):
    started = time.perf_counter()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 853), timeout=4) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni):
                pass
        rtt = round((time.perf_counter() - started) * 1000, 1)
        log.info(f"dot {ip} ({sni}): ok rtt={rtt}ms")
        return {"ok": True, "rtt_ms": rtt}
    except Exception as exc:
        log.info(f"dot {ip} ({sni}): FAIL {type(exc).__name__}")
        return {"ok": False, "error": type(exc).__name__}


def _query_with_retry(server, domain, log):
    """One logical query = up to two wire attempts.

    A single dropped UDP packet must never become a verdict: field runs
    showed two transient timeouts on one resolver flipping a healthy
    network to a false whitelist classification.
    """
    ips, rtt, err = query_udp(server, domain)
    if not ips:
        ips2, rtt2, err2 = query_udp(server, domain)
        if ips2:
            log.info(f"dns {server} {domain}: first attempt failed ({err}), retry answered")
            return ips2, rtt2, err2
    return ips, rtt, err


def control_count(entry):
    """How many control domains this resolver managed to answer."""
    return sum(1 for d in CANARY_CONTROL if entry[d]["ips"])


def choose_reference(resolvers):
    """Pick the resolver the canary verdicts are read from.

    The healthiest resolver wins (most control domains answered); ties
    keep the natural order (system first, then publics). Returns
    (label, control_ok) where control_ok means the best resolver
    answered at least 2 of the 3 control domains — a network is only
    'controls dead' when *every* resolver fails them.
    """
    labels = list(resolvers.keys())
    ref = max(labels, key=lambda l: (control_count(resolvers[l]), -labels.index(l)))
    return ref, control_count(resolvers[ref]) >= 2


# --------------------------------------------------------------------------
# Group entry point
# --------------------------------------------------------------------------

def run(ctx):
    """Quick mode (ctx.quick): canaries only, one attempt per domain,
    resolvers = system (if any) + 1.1.1.1, no DoH/DoT. Same result shape."""
    log = ctx.log
    quick = getattr(ctx, "quick", False)
    result = {"resolvers": {}, "canary": {}, "doh": {}, "dot": {}}

    servers = {}
    sys_resolvers = system_resolvers()
    if sys_resolvers:
        servers["system"] = sys_resolvers[0]
    if quick:
        servers["1.1.1.1"] = "1.1.1.1"
    else:
        for ip in PUBLIC_RESOLVERS:
            servers[ip] = ip

    for label, server in servers.items():
        entry = {}
        for domain in CANARY_BLOCKED + CANARY_CONTROL:
            if quick:
                ips, rtt, err = query_udp(server, domain)
            else:
                ips, rtt, err = _query_with_retry(server, domain, log)
            poisoned = _is_poisoned(ips) if ips else False
            entry[domain] = {"ips": ips, "rtt_ms": rtt, "error": err, "poisoned": poisoned}
            log.info(
                f"dns {label}({server}) {domain}: ips={ips} rtt={rtt} err={err} poisoned={poisoned}"
            )
        result["resolvers"][label] = entry

    ref_label, control_ok = choose_reference(result["resolvers"])
    ref = result["resolvers"][ref_label]
    result["canary"] = {
        "reference_resolver": ref_label,
        "system_resolver_available": "system" in result["resolvers"],
        "system_poisoned_domains": [d for d in CANARY_BLOCKED if ref[d]["poisoned"]],
        "system_failed_domains": [
            d for d in CANARY_BLOCKED if not ref[d]["ips"] and not ref[d]["poisoned"]
        ],
        "control_ok": control_ok,
        "control_answered_best": control_count(ref),
    }

    if not quick:
        # Resolver comparison (v0.9.4): answered/poisoned/median RTT
        # per resolver + fastest clean one. Descriptive, not scored.
        comparison = {}
        for label, entry in result["resolvers"].items():
            rtts = sorted(v["rtt_ms"] for v in entry.values() if v["rtt_ms"] is not None)
            comparison[label] = {
                "answered": sum(1 for v in entry.values() if v["ips"]),
                "poisoned": sum(1 for v in entry.values() if v["poisoned"]),
                "median_rtt_ms": rtts[len(rtts)//2] if rtts else None,
            }
        clean = [(v["median_rtt_ms"], k) for k, v in comparison.items()
                 if v["poisoned"] == 0 and v["answered"] and v["median_rtt_ms"] is not None]
        result["comparison"] = comparison
        result["fastest_clean_resolver"] = min(clean)[1] if clean else None
        for name, url in DOH_ENDPOINTS:
            result["doh"][name] = probe_doh(name, url, log)
        for ip, sni in DOT_ENDPOINTS:
            result["dot"][ip] = probe_dot(ip, sni, log)

    return result

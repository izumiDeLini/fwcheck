"""Server mode (roadmap phase 4, v0.8.4): test this server's firewall.

Run ON the server itself (menu: Server — test this server's
firewall). A server owner needs different answers than a phone user:
can this box reach the outside (egress), what is already listening,
which VPN ports are free to bind, is DNS clean, is IPv6 there, and
is the path stable. No root required for the standard checks; when
already root, the listening inventory simply sees every process's
sockets too (the /proc view is not filtered by owner for ports).

Honesty (the project's standing principle): binding a port locally
proves the port is free on this box — it does NOT prove the port is
reachable from the internet, let alone from Iran. A cloud firewall
or provider filter can still drop it. True inbound reachability
needs an external probe; the report labels it unmeasured instead of
claiming it. Same for egress: measured to the named endpoints.
"""

import datetime
import errno
import socket
import time

from .tests import dns_checks, perf, stability

# Common VPN service ports an owner may want to serve on.
BIND_TCP_PORTS = [443, 8443, 30130, 30131, 30132]
BIND_UDP_PORTS = [443, 8443, 30132, 30133]
EGRESS_TCP = [("1.1.1.1", 443), ("1.1.1.1", 80), ("1.1.1.1", 53)]
STABILITY_PROBES = 40


# --- listening inventory (pure parsers, synthetic-testable) ----------

def parse_proc_net(text, proto):
    """Parse /proc/net/{tcp,tcp6,udp,udp6} content -> listening ports.

    TCP: state 0A = LISTEN. UDP: no listen state; a bound socket with
    no remote endpoint (rem_address port 0000) counts as listening.
    Returns sorted unique ports.
    """
    ports = set()
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        local, remote, state = parts[1], parts[2], parts[3]
        try:
            port = int(local.rsplit(":", 1)[1], 16)
        except (ValueError, IndexError):
            continue
        if proto == "tcp":
            if state.upper() == "0A":
                ports.add(port)
        else:
            try:
                remote_port = int(remote.rsplit(":", 1)[1], 16)
            except (ValueError, IndexError):
                continue
            if remote_port == 0 and port:
                ports.add(port)
    return sorted(ports)


def listening_ports(read_file=None):
    """Listening TCP/UDP ports from /proc (Linux). Empty off-Linux."""
    read = read_file or _read_proc
    out = {"tcp": set(), "udp": set(), "source": "/proc/net"}
    for name, proto in (("tcp", "tcp"), ("tcp6", "tcp"),
                        ("udp", "udp"), ("udp6", "udp")):
        text = read(name)
        if text:
            out[proto].update(parse_proc_net(text, proto))
    out["tcp"] = sorted(out["tcp"])
    out["udp"] = sorted(out["udp"])
    if not out["tcp"] and not out["udp"]:
        out["source"] = "unavailable (not Linux / no /proc)"
    return out


def _read_proc(name):
    try:
        with open(f"/proc/net/{name}", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


# --- egress / bind / network hints -----------------------------------

def egress_tcp(log, targets=EGRESS_TCP, connect=None, clock=time.perf_counter):
    """Outbound TCP connect to named endpoints; failures kept."""
    out = {}
    for host, port in targets:
        started = clock()
        try:
            if connect is not None:
                connect((host, port), 3.0)
            else:
                with socket.create_connection((host, port), timeout=3.0):
                    pass
            out[f"{host}:{port}"] = {"ok": True,
                                     "rtt_ms": round((clock() - started) * 1000, 1)}
        except OSError as exc:
            out[f"{host}:{port}"] = {"ok": False, "error": type(exc).__name__}
    log.info(f"server egress tcp {out}")
    return out


# errno values differ per OS: EADDRINUSE is 98 on Linux, 48 on macOS,
# 10048 (WSAEADDRINUSE) on Windows. The literal 98 used before made
# every in-use port on macOS/Windows show as "error:OSError" (found by
# the macOS/Windows CI jobs).
_IN_USE = {errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", errno.EADDRINUSE)}
_DENIED = {errno.EPERM, errno.EACCES, getattr(errno, "WSAEACCES", errno.EACCES)}


def bind_test(ports, proto, sock_factory=None):
    """Can we bind each port locally? free / in-use / denied.

    Bindable means free on this box only — NOT reachable from the
    internet (cloud/provider firewall unmeasured, labelled as such).
    """
    out = {}
    for port in ports:
        factory = sock_factory or _default_factory
        sock = factory(proto)
        try:
            sock.bind(("0.0.0.0", port))
            out[str(port)] = "free"
        except OSError as exc:
            out[str(port)] = ("in_use" if exc.errno in _IN_USE else
                              "denied" if exc.errno in _DENIED else
                              f"error:{type(exc).__name__}")
        finally:
            try:
                sock.close()
            except Exception:
                pass
    return out


def _default_factory(proto):
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    sock = socket.socket(socket.AF_INET, kind)
    if proto == "tcp":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    return sock


def ip_presence(getaddrinfo=None, udp_socket=None):
    """IPv4/IPv6 presence: local source address the OS would use.

    Uses a UDP 'connect' (no traffic sent) to learn the source
    address per family. This proves a route exists, not that the
    address is public — labelled as such in the report.
    """
    out = {"ipv4": None, "ipv6": None}
    for family, target, key in ((socket.AF_INET, ("1.1.1.1", 53), "ipv4"),
                                (socket.AF_INET6,
                                 ("2606:4700:4700::1111", 53), "ipv6")):
        try:
            sock = (udp_socket(family) if udp_socket
                    else socket.socket(family, socket.SOCK_DGRAM))
            try:
                sock.connect(target)
                out[key] = sock.getsockname()[0]
            finally:
                sock.close()
        except OSError:
            out[key] = None
    return out


def network_hints(read_file=None):
    """Default route + resolv.conf sanity (Linux, best-effort)."""
    read = read_file or _read_path
    hints = {"default_route": None, "nameservers": []}
    route = read("/proc/net/route")
    if route:
        for line in route.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "00000000":
                hints["default_route"] = parts[0]
                break
    resolv = read("/etc/resolv.conf")
    if resolv:
        hints["nameservers"] = [ln.split()[1] for ln in resolv.splitlines()
                                if ln.startswith("nameserver")
                                and len(ln.split()) > 1]
    return hints


def _read_path(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def time_hint(clock=time.time, read_file=None):
    """Clock sanity: is system time plausible (certs/REALITY care)?

    No network time source is trusted here; this only flags a clock
    that is obviously wrong (before 2025 or far future).
    """
    now = clock()
    return {"epoch": int(now), "plausible": 1735689600 < now < 4102444800}


# --- verdict ----------------------------------------------------------

def _bind_phrase(bind):
    """Exact words for measured bind states — never claim 'bindable'
    when every port was in use or denied (field bug on a real server
    2026-12-14: verdict said 'a bindable TCP port measured' while all
    results were in_use/denied)."""
    free = [p for p, s in bind.items() if s == "free"]
    in_use = [p for p, s in bind.items() if s == "in_use"]
    denied = [p for p, s in bind.items() if s == "denied"]
    parts = []
    if free:
        parts.append("port(s) " + ", ".join(free) + " free to bind here")
    if in_use:
        parts.append("already serving on port(s) " + ", ".join(in_use)
                     + " (in use)")
    if denied:
        parts.append("port(s) " + ", ".join(denied) + " denied — "
                     "privileged ports need root to test/bind")
    if not parts:
        parts.append("no bindable port measured")
    return "; ".join(parts)


def _servable(bind):
    return any(s in ("free", "in_use") for s in bind.values())


def verdict(result):
    """Plain-English 'this server can serve' lines from measurements."""
    egress = result.get("egress_tcp") or {}
    tcp_out = any(v.get("ok") for v in egress.values())
    bind_tcp = result.get("bind_tcp") or {}
    bind_udp = result.get("bind_udp") or {}
    dns = result.get("dns") or {}
    stab = result.get("stability") or {}
    lines = []
    reality = tcp_out and _servable(bind_tcp)
    lines.append(f"REALITY / TCP protocols: {'yes' if reality else 'no'}"
                 f" (egress {'ok' if tcp_out else 'failed'}; "
                 f"{_bind_phrase(bind_tcp)})")
    udp_ok = (stab.get("received") or 0) > 0 and _servable(bind_udp)
    lines.append(f"UDP protocols (Hysteria2/TUIC/WireGuard): "
                 f"{'yes' if udp_ok else 'no'}"
                 f" (UDP replies {stab.get('received') or 0}/"
                 f"{stab.get('sent') or 0}; {_bind_phrase(bind_udp)})")
    lines.append("DNS: " + ("clean" if dns.get("clean") else
                            "poisoned or unreachable — resolve inside "
                            "the tunnel / fix resolver"))
    lines.append("Inbound from the internet: NOT measured here — "
                 "bindable is not reachable; test from outside "
                 "(another network) before trusting a port.")
    return lines


# --- run + render -----------------------------------------------------

def run(log):
    """Run server mode; return the profile 'server_mode' section."""
    result = {
        "tested_at": datetime.datetime.now().astimezone()
                     .isoformat(timespec="seconds"),
        "egress_tcp": egress_tcp(log),
        "listening": listening_ports(),
        "bind_tcp": bind_test(BIND_TCP_PORTS, "tcp"),
        "bind_udp": bind_test(BIND_UDP_PORTS, "udp"),
        "ip": ip_presence(),
        "hints": network_hints(),
        "time": time_hint(),
    }
    # DNS cleanliness: canary domains via 1.1.1.1 + DoH/DoT reachability.
    dns = {"clean": None, "poisoned_domains": [], "doh": {}, "dot": {}}
    try:
        poisoned = []
        answered = 0
        for domain in ("youtube.com", "telegram.org", "example.com"):
            ips, _rtt, err = dns_checks.query_udp("1.1.1.1", domain)
            if ips:
                answered += 1
                if dns_checks._is_poisoned(ips):
                    poisoned.append(domain)
        dns["poisoned_domains"] = poisoned
        dns["clean"] = bool(answered) and not poisoned
        for name, url in dns_checks.DOH_ENDPOINTS:
            dns["doh"][name] = bool(dns_checks.probe_doh(name, url, log))
        for ip, sni in dns_checks.DOT_ENDPOINTS:
            dns["dot"][sni] = bool(dns_checks.probe_dot(ip, sni, log))
    except Exception as exc:  # a check must never kill the mode
        log.error(f"server dns check crashed: {type(exc).__name__}: {exc}")
    result["dns"] = dns
    result["stability"] = stability.probe_burst(STABILITY_PROBES, log)
    result["perf"] = {"download": perf.download_test(log, 1_000_000),
                      "upload": perf.upload_test(log, 100_000)}
    result["verdict"] = verdict(result)
    log.info(f"server mode verdict={result['verdict']}")
    return result


def _yes_no(value):
    return "yes" if value else "no"


def _ports_text(ports):
    return ", ".join(str(p) for p in ports) if ports else "none"


def _bind_text(bind):
    labels = {"free": "free", "in_use": "in use",
              "denied": "denied (needs root)"}
    if not bind:
        return "not tested"
    return ", ".join(f"{p} {labels.get(s, s)}" for p, s in bind.items())


def render(result):
    lines = ["Server mode — this server's firewall", "=" * 40, ""]
    lines.append("Outbound egress (TCP):")
    for target, v in (result.get("egress_tcp") or {}).items():
        lines.append(f"  {target:<14} " + (f"✓ ok ({v.get('rtt_ms')} ms)"
                                            if v.get("ok")
                                            else f"✗ FAILED ({v.get('error')})"))
    dns = result.get("dns") or {}
    poisoned = dns.get("poisoned_domains") or []
    lines.append(f"DNS clean: {_yes_no(dns.get('clean'))}"
                 + (f"  (poisoned: {', '.join(poisoned)})" if poisoned else ""))
    for label, group in (("DoH", dns.get("doh") or {}),
                         ("DoT", dns.get("dot") or {})):
        if group:
            lines.append(f"  {label}: " + ", ".join(
                f"{name} {'✓' if ok else '✗'}" for name, ok in group.items()))
    ip = result.get("ip") or {}
    lines.append(f"IPv4 route source: {ip.get('ipv4') or 'none'}")
    lines.append(f"IPv6 route source: {ip.get('ipv6') or 'none'}")
    hints = result.get("hints") or {}
    lines.append(f"Default route via: {hints.get('default_route') or 'unknown'}")
    lines.append("Nameservers: "
                 + (", ".join(hints.get("nameservers") or []) or "none found"))
    lines.append(f"Clock plausible: "
                 f"{_yes_no((result.get('time') or {}).get('plausible'))}")
    listening = result.get("listening") or {}
    lines.append(f"Listening TCP ports: {_ports_text(listening.get('tcp'))}")
    lines.append(f"Listening UDP ports: {_ports_text(listening.get('udp'))}")
    lines.append(f"  (source: {listening.get('source')}; ports only, "
                 "no process names without root)")
    lines.append(f"Bind test TCP: {_bind_text(result.get('bind_tcp') or {})}")
    lines.append(f"Bind test UDP: {_bind_text(result.get('bind_udp') or {})}")
    stab = result.get("stability") or {}
    lines.append(f"Packet loss: {stab.get('loss_pct')}% "
                 f"({stab.get('received')}/{stab.get('sent')}), "
                 f"jitter {stab.get('jitter_ms')} ms, "
                 f"median RTT {stab.get('rtt_median_ms')} ms "
                 f"(path to 1.1.1.1:53/udp)")
    perf_r = result.get("perf") or {}
    down, up = perf_r.get("download") or {}, perf_r.get("upload") or {}
    lines.append(f"Speed check (short test, capped — not your full "
                 f"bandwidth): download {down.get('mbps')} Mbps, "
                 f"upload {up.get('mbps')} Mbps")
    lines.append("")
    lines.append("This server can serve:")
    for line in result.get("verdict") or []:
        lines.append(f"  - {line}")
    return "\n".join(lines)


def verdict_line(result):
    lines = result.get("verdict") or []
    return "Last server check: " + (lines[0] if lines else "no verdict")

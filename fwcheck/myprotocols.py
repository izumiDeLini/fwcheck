"""My protocols (v0.10.1): deep test of the user's OWN server endpoints.

Quick/Deep rank methods from generic evidence. This mode is the
complement the maintainer asked for after a specialist's point that
ping/SNI checks say little under the current firewall — upload and
packet-count limits decide whether a config really works. The user
adds their own endpoints as config share links only
(host:port typing was removed: a typed endpoint carries no SNI,
so REALITY transports failed their TLS probe for a reason that
said nothing about the server — field lesson 2026-12-24),
and each one gets a deep, per-protocol test:

- DNS resolution, TCP connect samples (latency/loss) or UDP
  datagram samples (reply/loss; silence is inconclusive, labelled),
- TLS/SNI staged probe when the protocol expects TLS/REALITY:
  handshake, then small application writes, recording the step
  where the connection dies (packet-count-limit signature),
- sustained upload of at least 12 MB: a real HTTP upload when the
  endpoint is the fwcheck control server (/up), otherwise a
  sustained send to the protocol port, honestly labelled — bytes
  accepted by the path/stack before stall/reset, NOT full protocol
  throughput (no protocol handshake is performed; credentials from
  links are parsed for host/port/SNI only and never stored),
- download when the endpoint supports it (control server /dl),
  otherwise opportunistic bytes received, labelled as such,
- expert log per protocol: status, reason, evidence, sub-scores,
  cap applied and why — same honesty rules as the ranking.

Nothing here guesses: a score claims only what was measured, caps
say what was not, and secrets never enter the profile or config.
"""

import datetime
import ipaddress
import socket
import ssl
import time

from .tests import expert as expert_mod
from .tests import server as server_mod
from .tests import udp as udp_mod

# Link parsing lives in links.py (split for maintainability); re-exported here so
# existing imports (myprotocols.parse_entry, myprotocols._entry, ...)
# keep working.
from .links import (  # noqa: F401
    ALIASES, LINK_SCHEMES, PROTOCOLS, QUIC_PROTOCOLS, _entry, _is_ip,
    _parse_awg, _parse_link, _parse_vmess, normalize_protocol,
    parse_entries, parse_entry,
)

UPLOAD_BYTES = 12 * 1024 * 1024  # >=12 MB: the specialist's threshold
DOWNLOAD_BYTES = 12 * 1024 * 1024
SAMPLES = 5
TIMEOUT = 4.0
STALL_TIMEOUT = 5.0  # a live flow quiet longer than this has stalled
UPLOAD_DEADLINE_S = 180.0  # deep: duration not critical, but bounded
CHUNK = 16384
UDP_DATAGRAM = 1200
UDP_PACE_S = 0.002  # ~4.8 Mbit/s ceiling so local drops don't fake loss


# --- probes -----------------------------------------------------------

def _err(exc):
    return expert_mod._err_name(exc)


def _resolve(host):
    """Host -> (ip, error). An IP literal is used as is; a name is
    resolved, IPv4 first, then IPv6. gethostbyname is IPv4-only, so
    an IPv6 link failed as "DNS failed (gaierror)" (field run
    2026-12-27)."""
    try:
        ipaddress.ip_address(host)
        return host, None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC,
                                   socket.SOCK_STREAM)
    except OSError as exc:
        return None, _err(exc)
    for family in (socket.AF_INET, socket.AF_INET6):
        for info in infos:
            if info[0] == family:
                return info[4][0], None
    return None, "no address"


def _has_route(ip, port=443):
    """Whether this device has a route to ip at all. A UDP connect
    sends no packet; it only asks the OS for a route, so it tells
    "this network has no IPv6" apart from "the firewall blocked it"
    (field run 2026-12-27: provider gives no IPv6)."""
    sock = socket.socket(_family(ip), socket.SOCK_DGRAM)
    try:
        sock.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _family(ip):
    """Socket family for an address string."""
    return socket.AF_INET6 if ":" in (ip or "") else socket.AF_INET


def tcp_samples(ip, port, count=SAMPLES, timeout=TIMEOUT):
    rtts, errors = [], []
    for _ in range(count):
        sock = socket.socket(_family(ip), socket.SOCK_STREAM)
        sock.settimeout(timeout)
        started = time.perf_counter()
        try:
            sock.connect((ip, port))
            rtts.append(round((time.perf_counter() - started) * 1000, 1))
        except OSError as exc:
            errors.append(_err(exc))
        finally:
            sock.close()
    return _sample_stats(count, rtts, errors)


def udp_samples(ip, port, protocol, count=SAMPLES, timeout=2.0):
    """Datagrams to the endpoint; a reply is proof, silence is not
    disproof (most UDP protocols ignore unauthenticated packets)."""
    rtts, errors = [], []
    for _ in range(count):
        sock = socket.socket(_family(ip), socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        payload = (udp_mod._quic_vn_trigger()
                   if protocol in QUIC_PROTOCOLS else b"\x00" * 64)
        started = time.perf_counter()
        try:
            sock.sendto(payload, (ip, port))
            data, _ = sock.recvfrom(4096)
            rtts.append(round((time.perf_counter() - started) * 1000, 1))
            errors.append("reply:" + ("quic-vn" if udp_mod.is_version_negotiation(data)
                                      else f"{len(data)}B"))
        except OSError as exc:
            errors.append(_err(exc))
        finally:
            sock.close()
    stats = _sample_stats(count, rtts, [e for e in errors
                                        if not e.startswith("reply:")])
    stats["replies"] = len(rtts)
    stats["reply_kinds"] = [e[6:] for e in errors if e.startswith("reply:")]
    stats["silence_inconclusive"] = not rtts
    return stats


def _sample_stats(count, rtts, errors):
    stats = {"sent": count, "ok": len(rtts),
             "loss_pct": round(100.0 * (count - len(rtts)) / count, 1),
             "rtt_median_ms": None, "jitter_ms": None, "errors": errors}
    if rtts:
        ordered = sorted(rtts)
        stats["rtt_median_ms"] = ordered[len(ordered) // 2]
    if len(rtts) >= 2:
        diffs = [abs(b - a) for a, b in zip(rtts, rtts[1:])]
        stats["jitter_ms"] = round(sum(diffs) / len(diffs), 1)
    return stats


def tls_staged(ip, entry, timeout=TIMEOUT):
    """TLS handshake with the entry's SNI, then small writes.

    Records the step where the connection dies — the packet-count
    signature — counting application steps as a lower bound."""
    steps, sent, received = [], 0, 0
    sni = entry.get("sni") or entry["host"]
    raw = socket.socket(_family(ip), socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, entry["port"]))
        steps.append({"step": "tcp_connect", "ok": True})
    except OSError as exc:
        steps.append({"step": "tcp_connect", "ok": False, "error": _err(exc)})
        raw.close()
        return _staged_finish(steps, "tcp_connect", _err(exc), sent, received)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # REALITY presents a borrowed cert
    try:
        sock = ctx.wrap_socket(raw, server_hostname=sni)
        steps.append({"step": "tls_handshake", "ok": True,
                      "detail": f"{sock.version()} sni={sni}"})
    except (OSError, ssl.SSLError) as exc:
        steps.append({"step": "tls_handshake", "ok": False,
                      "error": _err(exc)})
        raw.close()
        return _staged_finish(steps, "tls_handshake", _err(exc), sent, received)
    sock.settimeout(1.0)
    died = error = None
    for i in range(1, 13):
        try:
            sock.sendall(b"f" * 256)
            sent += 256
            steps.append({"step": f"app_write_{i}", "ok": True})
        except (OSError, ssl.SSLError) as exc:
            steps.append({"step": f"app_write_{i}", "ok": False,
                          "error": _err(exc)})
            died, error = f"app_write_{i}", _err(exc)
            break
        try:
            data = sock.recv(4096)
            received += len(data)
            if not data:
                steps.append({"step": f"app_read_{i}", "ok": False,
                              "error": "closed"})
                died, error = f"app_read_{i}", "closed"
                break
            steps.append({"step": f"app_read_{i}", "ok": True,
                          "detail": f"{len(data)} B"})
        except (socket.timeout, TimeoutError):
            pass  # server waiting for a real protocol frame: alive
        except (OSError, ssl.SSLError) as exc:
            steps.append({"step": f"app_read_{i}", "ok": False,
                          "error": _err(exc)})
            died, error = f"app_read_{i}", _err(exc)
            break
    sock.close()
    return _staged_finish(steps, died, error, sent, received)


def _staged_finish(steps, died, error, sent, received):
    completed = sum(1 for s in steps if s["ok"])
    suspected, explanation = expert_mod.classify_death(completed, died, error)
    return {"steps": steps, "steps_completed": completed,
            "died_at": died, "error": error, "bytes_sent": sent,
            "bytes_received": received,
            "suspected_packet_limit": suspected,
            "explanation": explanation,
            "counting": ("application steps (writes/reads performed), "
                         "not wire packets; each step is >=1 packet, "
                         "so the step count is a lower bound")}


def sustained_upload_tcp(ip, entry, nbytes=UPLOAD_BYTES, log=None,
                         deadline_s=UPLOAD_DEADLINE_S):
    """Sustained send to a raw protocol port (TLS-wrapped when the
    protocol expects it). Honest label: bytes the path/stack
    accepted before stall/reset — not protocol throughput."""
    use_tls = entry.get("tls_expected")
    started = time.perf_counter()
    sent = 0
    per_second, bucket, bucket_start = [], 0, started
    error = stage = None
    sock = socket.socket(_family(ip), socket.SOCK_STREAM)
    sock.settimeout(STALL_TIMEOUT)
    try:
        sock.connect((ip, entry["port"]))
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(
                sock, server_hostname=entry.get("sni") or entry["host"])
        body = b"u" * CHUNK
        while sent < nbytes:
            if time.perf_counter() - started > deadline_s:
                error, stage = "deadline", "send"
                break
            take = min(CHUNK, nbytes - sent)
            try:
                sock.sendall(body[:take])
            except (OSError, ssl.SSLError) as exc:
                error, stage = _err(exc), "send"
                break
            sent += take
            bucket += take
            now = time.perf_counter()
            if now - bucket_start >= 1.0:
                per_second.append(bucket)
                bucket, bucket_start = 0, now
    except (OSError, ssl.SSLError) as exc:
        error, stage = _err(exc), "connect_or_tls"
    finally:
        try:
            sock.close()
        except OSError:
            pass
    if bucket:
        per_second.append(bucket)
    duration = round(time.perf_counter() - started, 2)
    result = {
        "kind": "sustained-send (not protocol throughput)",
        "requested_bytes": nbytes, "sent_bytes": sent,
        "complete": sent >= nbytes, "duration_s": duration,
        "mbps": server_mod._mbps(sent, duration),
        "chunks": (sent + CHUNK - 1) // CHUNK,
        "per_second_bytes": per_second[:60],
        "error": error, "stalled_stage": stage if sent < nbytes else None,
        "stalled_after_bytes": sent if sent < nbytes else None,
        "label": ("bytes accepted by the local stack/path before "
                  "stall/reset; no protocol handshake was performed, "
                  "so this is not the protocol's real throughput"),
    }
    if log:
        log.info(f"my-protocols upload {entry['protocol']} "
                 f"{entry['host']}:{entry['port']}: {result}")
    return result


def sustained_upload_udp(ip, entry, nbytes=UPLOAD_BYTES, log=None,
                         deadline_s=UPLOAD_DEADLINE_S):
    started = time.perf_counter()
    sent = datagrams = 0
    error = None
    sock = socket.socket(_family(ip), socket.SOCK_DGRAM)
    payload = b"u" * UDP_DATAGRAM
    try:
        while sent < nbytes:
            if time.perf_counter() - started > deadline_s:
                error = "deadline"
                break
            take = min(UDP_DATAGRAM, nbytes - sent)
            try:
                sock.sendto(payload[:take], (ip, entry["port"]))
            except OSError as exc:
                error = _err(exc)
                break
            sent += take
            datagrams += 1
            time.sleep(UDP_PACE_S)
    finally:
        sock.close()
    duration = round(time.perf_counter() - started, 2)
    result = {
        "kind": "sustained-send-udp (not protocol throughput)",
        "requested_bytes": nbytes, "sent_bytes": sent,
        "complete": sent >= nbytes, "duration_s": duration,
        "mbps": server_mod._mbps(sent, duration),
        "datagrams": datagrams, "error": error,
        "label": ("datagrams sent, paced; UDP gives no delivery "
                  "confirmation, so this proves egress only"),
    }
    if log:
        log.info(f"my-protocols udp upload {entry['protocol']}: {result}")
    return result


def opportunistic_download(ip, entry, timeout=3.0):
    """Bytes a raw endpoint volunteers after connect. Not a
    throughput measurement unless a real transfer happened."""
    received = 0
    error = None
    sock = socket.socket(_family(ip), socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, entry["port"]))
        while received < 65536:
            data = sock.recv(16384)
            if not data:
                break
            received += len(data)
    except OSError as exc:
        error = _err(exc)
    finally:
        sock.close()
    return {"kind": "opportunistic (bytes volunteered by endpoint)",
            "received_bytes": received, "error": error,
            "label": "not a download throughput measurement"}


# --- scoring ----------------------------------------------------------

def score_entry(entry, ev):
    """(score, cap, cap_reason, sub_scores, status, reason).

    Caps claim only measured evidence: full control-server HTTP
    transfer 90; TLS handshake + sustained send 75; raw TCP send
    60; UDP reply 55; UDP silence 30 (inconclusive); blocked ~0."""
    sub = {"reachability": None, "tls": None, "upload": None,
           "download": None, "latency_loss": None}
    samples = ev.get("samples") or {}
    if samples.get("sent"):
        sub["reachability"] = round(100 * samples["ok"] / samples["sent"])
        loss = samples.get("loss_pct") or 0
        rtt = samples.get("rtt_median_ms")
        lat = 100 - min(60, loss * 2)
        if rtt is not None:
            lat -= 0 if rtt < 80 else 10 if rtt < 180 else 25
        sub["latency_loss"] = max(0, round(lat))
    staged = ev.get("staged") or {}
    if staged:
        hs = next((s for s in staged.get("steps", [])
                   if s["step"] == "tls_handshake"), None)
        if hs is not None:
            sub["tls"] = 100 if hs["ok"] else 0
    up = ev.get("upload") or {}
    if up.get("requested_bytes"):
        frac = min(1.0, (up.get("sent_bytes") or 0) / up["requested_bytes"])
        sub["upload"] = round(100 * frac)
    down = ev.get("download") or {}
    if down.get("requested_bytes"):
        frac = min(1.0, (down.get("received_bytes") or 0)
                   / down["requested_bytes"])
        sub["download"] = round(100 * frac)

    transport = entry["transport"]
    if ev.get("no_route"):
        fam = "IPv6" if ev["no_route"] == "ipv6" else "IPv4"
        return 0, 0, f"this network has no {fam} route", sub, \
            "not measured", (f"this network has no {fam} route, so the "
                             "server was not tested (not a block)")
    if ev.get("dns_error"):
        return 0, 0, "name did not resolve", sub, "blocked", \
            f"DNS failed ({ev['dns_error']})"
    if transport in ("tcp", "both") and samples.get("ok", 0) == 0:
        return 5, 10, "TCP connect never completed", sub, "blocked", \
            f"TCP connect failed {samples.get('sent')}x " \
            f"({', '.join(samples.get('errors') or []) or 'no route'})"
    if entry["protocol"] == "control" and up.get("complete"):
        cap, cap_reason = 90, ("real HTTP upload+download measured; "
                               "capped at 90 (path, not protocol)")
    elif sub["tls"] == 100:
        cap, cap_reason = 75, ("TLS/REALITY handshake measured, protocol "
                               "handshake not performed; capped at 75")
    elif transport == "udp" and not samples.get("replies"):
        cap, cap_reason = 30, ("UDP silence is inconclusive (endpoint may "
                               "ignore unauthenticated packets); capped at 30")
    elif transport == "udp":
        cap, cap_reason = 55, ("UDP reply measured, protocol handshake "
                               "not performed; capped at 55")
    else:
        cap, cap_reason = 60, ("raw TCP sustained send only, protocol "
                               "handshake not performed; capped at 60")
    weights = {"reachability": 0.25, "tls": 0.2, "upload": 0.35,
               "download": 0.1, "latency_loss": 0.1}
    total_w = sum(w for k, w in weights.items() if sub[k] is not None)
    raw = (sum(weights[k] * sub[k] for k in weights if sub[k] is not None)
           / total_w) if total_w else 0
    score = max(0, min(cap, round(raw / 100 * cap) if cap else 0))
    # A completed >=12MB upload is strong evidence even if the
    # weighted blend is dragged by latency: never below 70% of cap.
    if up.get("complete") and sub["reachability"]:
        score = max(score, round(cap * 0.7))
    if staged.get("suspected_packet_limit"):
        score = min(score, 25)
    if transport == "udp" and not samples.get("replies"):
        # Silence proves nothing either way: most UDP protocols ignore
        # unauthenticated packets. Never "blocked" on silence alone
        # (field run 2026-12-27: "blocked 17" beside "inconclusive").
        status = "inconclusive"
    elif score >= 65:
        status = "works"
    elif score >= 20:
        status = "partial"
    else:
        status = "blocked"
    reason = _reason(entry, ev, sub, staged)
    return score, cap, cap_reason, sub, status, reason


def _reason(entry, ev, sub, staged):
    bits = []
    samples = ev.get("samples") or {}
    if entry["transport"] == "udp":
        bits.append(f"UDP replies {samples.get('replies', 0)}/"
                    f"{samples.get('sent', 0)}"
                    + (" (silence inconclusive)"
                       if samples.get("silence_inconclusive") else ""))
    elif samples.get("sent"):
        bits.append(f"TCP connect {samples['ok']}/{samples['sent']}, "
                    f"median {samples.get('rtt_median_ms')} ms, "
                    f"loss {samples.get('loss_pct')}%")
    if sub.get("tls") is not None:
        bits.append("TLS handshake ok" if sub["tls"] == 100
                    else "TLS handshake failed")
    if staged.get("died_at"):
        bits.append(f"died at {staged['died_at']} "
                    f"({staged.get('error')}) after "
                    f"{staged.get('steps_completed')} steps")
        if staged.get("suspected_packet_limit"):
            bits.append("packet-count limit suspected")
    up = ev.get("upload") or {}
    if up.get("requested_bytes"):
        bits.append(f"upload {up.get('sent_bytes', 0) / 1048576:.1f}/"
                    f"{up['requested_bytes'] / 1048576:.0f} MB "
                    f"at {up.get('mbps')} Mbit/s"
                    + ("" if up.get("complete")
                       else f", stopped ({up.get('error')})"))
    return "; ".join(bits) or "no evidence"


# --- run --------------------------------------------------------------

def probe_entry(entry, log, upload_bytes=UPLOAD_BYTES,
                download_bytes=DOWNLOAD_BYTES):
    ip, dns_error = _resolve(entry["host"])
    ev = {"dns_ip": ip, "dns_error": dns_error}
    if ip and not dns_error and not _has_route(ip, entry["port"]):
        ev["no_route"] = ("ipv6" if _family(ip) == socket.AF_INET6
                          else "ipv4")
    elif ip and not dns_error:
        if entry["transport"] == "udp":
            ev["samples"] = udp_samples(ip, entry["port"],
                                        entry["protocol"])
        else:
            ev["samples"] = tcp_samples(ip, entry["port"])
            if entry["transport"] == "both":
                ev["udp_samples"] = udp_samples(ip, entry["port"],
                                                entry["protocol"])
        if entry["tls_expected"] and entry["transport"] != "udp":
            ev["staged"] = tls_staged(ip, entry)
        if entry["protocol"] == "control" and entry.get("control_url"):
            base = entry["control_url"]
            ev["upload"] = server_mod.upload_test(
                base, log, nbytes=upload_bytes, small=200_000)
            ev["upload"]["kind"] = "control-server HTTP upload (/up)"
            ev["upload"]["requested_bytes"] = upload_bytes
            ev["download"] = server_mod.download_test(
                base, log, nbytes=download_bytes)
            ev["download"]["kind"] = "control-server HTTP download (/dl)"
        elif entry["transport"] == "udp":
            ev["upload"] = sustained_upload_udp(
                ip, entry, nbytes=upload_bytes, log=log)
            ev["download"] = {"kind": "not measured (UDP endpoint)",
                              "received_bytes": None,
                              "label": "no download channel measured"}
        else:
            ev["upload"] = sustained_upload_tcp(
                ip, entry, nbytes=upload_bytes, log=log)
            ev["download"] = opportunistic_download(ip, entry)
    score, cap, cap_reason, sub, status, reason = score_entry(entry, ev)
    result = {
        "protocol": entry["protocol"], "host": entry["host"],
        "port": entry["port"], "sni": entry.get("sni"),
        "transport": entry["transport"], "name": entry.get("name"),
        "status": status, "score": score, "cap": cap,
        "cap_reason": cap_reason, "reason": reason,
        "sub_scores": sub, "evidence": ev,
    }
    log.info(f"my-protocols {entry['protocol']} {entry['host']}:"
             f"{entry['port']} -> {status} {score}/{cap} {reason}")
    return result


def run(entries, log, upload_bytes=UPLOAD_BYTES,
        download_bytes=DOWNLOAD_BYTES):
    results = [probe_entry(e, log, upload_bytes, download_bytes)
               for e in entries]
    results.sort(key=lambda r: -r["score"])
    return {
        "tested_at": datetime.datetime.now().astimezone()
                     .isoformat(timespec="seconds"),
        "entries": [{k: e.get(k) for k in
                     ("protocol", "host", "port", "sni", "transport",
                      "name", "control_url")} for e in entries],
        "results": results,
        "upload_bytes": upload_bytes,
        "honesty": ("Scores claim only measured evidence. Raw-port "
                    "uploads are sustained sends, not protocol "
                    "throughput; no protocol handshake is performed "
                    "and link credentials are never stored."),
    }


def render(result):
    lines = ["My protocols — deep test of your own endpoints", "-" * 40]
    for r in result.get("results", []):
        label = r["name"] or f"{r['protocol']} {r['host']}:{r['port']}"
        if r["status"] == "not measured":
            lines.append(f"{label} [{r['protocol']}/{r['transport']}]: "
                         "not measured")
            lines.append(f"  why: {r['reason']}")
            continue
        lines.append(f"{label} [{r['protocol']}/{r['transport']}]: "
                     f"{r['status']} {r['score']}/100 (cap {r['cap']})")
        lines.append(f"  why: {r['reason']}")
        lines.append(f"  cap: {r['cap_reason']}")
        subs = ", ".join(f"{k}={v}" for k, v in r["sub_scores"].items()
                         if v is not None)
        if subs:
            lines.append(f"  sub-scores: {subs}")
        up = (r["evidence"].get("upload") or {})
        if up.get("label"):
            lines.append(f"  upload note: {up['label']}")
    if result.get("results"):
        best = result["results"][0]
        lines.append("")
        lines.append(f"Best of yours: {best['protocol']} "
                     f"{best['host']}:{best['port']} ({best['score']}/100)")
        if not any(r.get("protocol") == "control" for r in result["results"]):
            lines.append("")
            lines.extend(SERVER_HINT)
    return "\n".join(lines)


# Raw-port uploads to a REALITY/TLS or Shadowsocks port end at the
# server's fallback: without the protocol's own authentication the
# server forwards or drops the bytes, so the transfer resets early
# (field run 2026-12-27). A control-server URL on the same server
# carries a real HTTP upload and download.
SERVER_HINT = [
    "Tip: for a full upload/download test, add your server's control-server",
    "URL (https://your-server:8443, see server/README.md) beside your links.",
    "Raw-port uploads stop early by design: without the protocol's own",
    "handshake the server drops or forwards the bytes.",
]

"""Timestamped diagnostic log — the professional user's debugging trail.

Every probe the engine makes can be recorded here: what was sent, what came
back, timings, and the decisions taken. Since v0.8.7 the JSON result file alone is the menu output;
this log is written only when a script explicitly passes --log,
because it can contain network
details (resolver addresses, the public IP) that are the user's to share.
"""

import datetime
import ipaddress
import re
import threading

# --redact: mask addresses and credentials before they reach the log file,
# so a log can be shared in a public issue. Set once by the CLI.
_REDACT = False

_IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Za-z:])")
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_LINK_USERINFO = re.compile(r"\b((?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|wg|vpn)://)[^@\s/]+@", re.I)
# Public resolvers and test endpoints stay readable: they identify nobody.
_KEEP_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
             "149.112.112.112", "208.67.222.222", "208.67.220.220",
             "127.0.0.1", "0.0.0.0"}


def set_redact(enabled):
    global _REDACT
    _REDACT = bool(enabled)


def _mask_v4(m):
    ip = m.group(0)
    if ip in _KEEP_IPS:
        return ip
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return ip  # a version string or similar, not an address
    return f"{m.group(1)}.{m.group(2)}.x.x"


def _mask_v6(m):
    raw = m.group(1)
    try:
        addr = ipaddress.IPv6Address(raw)
    except ValueError:
        return raw  # timestamps like 12:34:56 are not addresses
    if addr.is_loopback:
        return raw
    head = addr.exploded.split(":")[:2]
    return ":".join(h.lstrip("0") or "0" for h in head) + ":x:x:x:x:x:x"


def redact(text):
    """Mask non-public IPs, UUIDs and link credentials in one log line."""
    text = _LINK_USERINFO.sub(lambda m: m.group(1) + "***@", text)
    text = _UUID.sub("********-****-****-****-************", text)
    text = _IPV4.sub(_mask_v4, text)
    text = _IPV6.sub(_mask_v6, text)
    return text


def _now():
    return datetime.datetime.now().astimezone().isoformat(timespec="milliseconds")


class DiagLog:
    def __init__(self, path=None, debug=False, redact=None):
        self.path = path
        self.debug_enabled = debug
        self.redact_enabled = redact
        self._fh = open(path, "a", encoding="utf-8") if path else None
        self._lock = threading.Lock()

    def _write(self, level, msg):
        msg = str(msg)
        if self.redact_enabled or (self.redact_enabled is None and _REDACT):
            msg = redact(msg)
        line = f"{_now()} [{level}] {msg}"
        if self._fh:
            with self._lock:
                self._fh.write(line + "\n")
                self._fh.flush()

    def info(self, msg):
        self._write("INFO", msg)

    def debug(self, msg):
        if self.debug_enabled:
            self._write("DEBUG", msg)

    def warn(self, msg):
        self._write("WARN", msg)

    def error(self, msg):
        self._write("ERROR", msg)

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None

"""Config share-link parsing for My protocols.

Split out of myprotocols.py (behaviour unchanged) so the parsers can
be read, tested and fuzzed on their own. myprotocols re-exports every
name defined here, so ``myprotocols.parse_entry`` and friends keep
working for existing callers and tests.

Links only: vless://, trojan://, vmess://, ss://, hysteria2:// (hy2),
tuic://, ssh://, mieru://, anytls://, naive://, snell://, wg:// /
wireguard://, AmneziaWG vpn:// (and Throne's wg://<base64 conf>), and a
control-server http(s):// URL. Credentials in links are read only far
enough to find host/port/SNI and are never returned.
"""

import base64
import ipaddress
import json
import re
import socket
import urllib.parse

# protocol -> (transport, tls_expected)
PROTOCOLS = {
    "grpc": ("tcp", True), "xhttp": ("tcp", True),
    "reality": ("tcp", True), "vless": ("tcp", True),
    "trojan": ("tcp", True), "vmess": ("tcp", True),
    "ws": ("tcp", True), "httpupgrade": ("tcp", True),
    "naive": ("tcp", True), "anytls": ("tcp", True),
    "shadowtls": ("tcp", True), "openconnect": ("tcp", True),
    "snell": ("tcp", False), "mieru": ("tcp", False),
    "shadowsocks": ("both", False), "ssh": ("tcp", False),
    "socks": ("tcp", False), "http-proxy": ("tcp", False),
    "hysteria2": ("udp", False), "tuic": ("udp", False),
    "wireguard": ("udp", False), "amneziawg": ("udp", False),
    "openvpn": ("udp", False), "ikev2": ("udp", False),
    "masque": ("udp", False), "xdrive": ("udp", False),
    "mkcp": ("udp", False), "quic": ("udp", False),
    "control": ("tcp", True),
}
ALIASES = {
    "ss": "shadowsocks", "ss2022": "shadowsocks",
    "hy2": "hysteria2", "hysteria": "hysteria2",
    "wg": "wireguard", "awg": "amneziawg",
    "websocket": "ws", "http-upgrade": "httpupgrade",
    "naiveproxy": "naive", "socks5": "socks",
    "tcp": "reality", "tls": "vless",
}
LINK_SCHEMES = {
    "vless": "vless", "trojan": "trojan", "vmess": "vmess",
    "ss": "shadowsocks", "hysteria2": "hysteria2", "hy2": "hysteria2",
    "tuic": "tuic", "ssh": "ssh", "mieru": "mieru",
    "anytls": "anytls", "naive": "naive", "snell": "snell",
}
QUIC_PROTOCOLS = {"hysteria2", "tuic", "masque", "xdrive", "quic"}


def normalize_protocol(name):
    name = (name or "").strip().lower()
    name = ALIASES.get(name, name)
    return name if name in PROTOCOLS else None


def _entry(protocol, host, port, sni=None, security=None,
           transport_hint=None, name=None, control_url=None):
    transport, tls_expected = PROTOCOLS[protocol]
    if transport_hint in ("tcp", "udp"):
        transport = transport_hint
    if security in ("tls", "reality"):
        tls_expected = True
    elif security == "none":
        tls_expected = False
    return {
        "protocol": protocol, "host": host, "port": int(port),
        "sni": sni or None, "security": security,
        "transport": transport, "tls_expected": tls_expected,
        "name": name or None, "control_url": control_url,
        "from_link": True,
    }


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except (ValueError, TypeError):
        pass
    try:
        socket.inet_aton(host)  # also accepts short forms like 10.1
        return True
    except (OSError, ValueError, TypeError):
        # ValueError: embedded NUL; TypeError: not a string (found by
        # tests/test_links_fuzz.py — both used to escape parse_entry).
        return isinstance(host, str) and ":" in host


# A usable host or SNI: an IP address, or a name made of letters
# (Unicode allowed for IDNs), digits, "-", "_" and ".". Anything else
# (spaces, "@", "/", control characters, ...) is a mangled link.
_NAME_RE = re.compile(r"^[\w-]+(\.[\w-]+)*\.?$")

# Schemes whose links always carry a credential before "@". Without
# the "@" the credential would be read as the host and end up in the
# saved config and on screen, so such a link is refused instead.
_CRED_SCHEMES = {"vless", "trojan", "tuic", "ss"}


def _valid_host(host):
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return ":" not in host and bool(_NAME_RE.match(host))


def _port(text, default=None):
    """Port text -> int in 1..65535, default when absent, None when
    invalid. ASCII digits only: int() also accepts " 80", "+80" and
    other scripts' digits, which no client accepts."""
    if text is None or text == "":
        return default
    text = str(text)
    if not (text.isascii() and text.isdigit()):
        return None
    port = int(text)
    return port if 1 <= port <= 65535 else None


def _urlparse(raw):
    """urlparse that returns None instead of raising: it raises
    ValueError on an unbalanced "[", an invalid bracketed IPv6 host,
    and netlocs that change under NFKC normalisation."""
    try:
        return urllib.parse.urlparse(raw)
    except ValueError:
        return None


def _url_host_port(parsed, default_port):
    """(host, port) from a parsed URL, or (None, None) if unusable.

    Parses the port itself instead of ParseResult.port, which raises
    on a non-numeric or out-of-range port (any typo in a pasted link
    used to crash the CLI with a traceback) and turns ":0" into a
    silent default."""
    if parsed is None:
        return None, None
    try:
        host = parsed.hostname
    except ValueError:
        return None, None
    if not _valid_host(host):
        return None, None
    hostport = parsed.netloc.rpartition("@")[2]
    if hostport.startswith("["):
        after = hostport.partition("]")[2]
        if after and not after.startswith(":"):
            return None, None
    else:
        after = hostport
    port_text = after.rpartition(":")[2] if ":" in after else ""
    port = _port(port_text, default_port)
    if port is None:
        return None, None
    return host, port


def _plain_authority(parsed):
    """True when the authority is a full host:port: an IP address or a
    dotted name with an explicit valid port. A password cut short at
    "/", "?" or "#" practically never looks like that."""
    netloc = parsed.netloc
    if not netloc or "@" in netloc:
        return False
    host, port = _url_host_port(parsed, None)
    if not host or port is None:
        return False
    return _is_ip(host) or "." in host.strip(".")


def _credential_cut_short(raw, parsed):
    """True when a credential with an unescaped "/", "?" or "#" cut
    the authority short: "hy2://pass/word@host" parses with host
    "pass", so the start of the password would be saved as the host.
    Such a link is refused (percent-encode the credential instead)."""
    if parsed is None or "@" in parsed.netloc:
        return False
    if _plain_authority(parsed):
        # "hy2://example.com:443/?sni=x#me@home": the authority is a
        # complete host:port on its own, so the "@" belongs to the
        # query or the display name, not to a cut-short credential.
        return False
    before, sep, after = raw.split("://", 1)[1].partition("@")
    if not sep or not any(c in before for c in "/?#"):
        return False
    hostport = re.split(r"[/?#]", after, maxsplit=1)[0]
    for candidate in (hostport, hostport.rsplit(":", 1)[0]):
        if _url_host_port(_urlparse("x://" + candidate), 1)[0]:
            return True
    return False


def _first_name(*candidates):
    for value in candidates:
        if _valid_host(value):
            return value
    return None


def parse_entry(raw):
    """One config link -> sanitized dict, or None when unusable.

    Links only: share links (vless://, trojan://, ss://,
    hysteria2://, tuic://, vmess://, ssh://, vpn:// AmneziaWG,
    ...), and a control-server URL (https://host:8443). A typed
    host:port is refused — it carries no SNI, so the TLS probe
    fails for a reason that says nothing about the server.
    Credentials in links are dropped here and never returned."""
    raw = _unquote((raw or "").strip())
    if not raw or "://" not in raw:
        return None
    return _parse_link(raw)


def _unquote(raw):
    """Drop one pair of matching surrounding quotes: shell-style
    quoting pasted into a links file is literal there (field run
    2026-12-27: every link in the file started with a quote)."""
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        return raw[1:-1].strip()
    return raw


def safe_preview(raw):
    """What to show for a link we could not use: its scheme only.
    The text after :// holds the credential (UUID, password, key),
    so it is never echoed (field run 2026-12-27 printed UUIDs)."""
    raw = _unquote((raw or "").strip())
    if "://" in raw:
        scheme = raw.split("://", 1)[0].lstrip("'\"").lower()
        if re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme):
            return f"{scheme}://… ({len(raw)} chars)"
    return f"entry without :// ({len(raw)} chars)"


def _parse_link(raw):
    scheme = raw.split("://", 1)[0].lower()
    if scheme in ("http", "https"):
        parsed = _urlparse(raw)
        host, port = _url_host_port(parsed, 443 if scheme == "https" else 80)
        if not host or _credential_cut_short(raw, parsed):
            return None
        base = f"{scheme}://{_bracket(host)}:{port}"
        return _entry("control", host, port,
                      sni=None if _is_ip(host) else host,
                      security="tls" if scheme == "https" else "none",
                      control_url=base)
    if scheme == "vmess":
        return _parse_vmess(raw)
    if scheme in ("vpn", "awg", "amneziawg", "wg"):
        # Throne exports AmneziaWG as wg://<base64 conf>; Amnezia
        # itself uses vpn://. A plain wg://host:port falls through
        # to the WireGuard host parse below.
        entry = _parse_awg(raw)
        if entry:
            return entry
        if scheme != "wg":
            return None
    if scheme in ("wireguard", "wg"):
        parsed = _urlparse(raw)
        host, port = _url_host_port(parsed, 51820)
        if not host or _credential_cut_short(raw, parsed):
            return None
        params = dict(urllib.parse.parse_qsl(parsed.query))
        protocol = ("amneziawg" if params.get("enable_amnezia") == "true"
                    else "wireguard")
        name = (urllib.parse.unquote(parsed.fragment)
                if parsed.fragment else None)
        return _entry(protocol, host, port, name=name)
    protocol = LINK_SCHEMES.get(scheme)
    if not protocol:
        return None
    parsed = _urlparse(raw)
    if parsed is None:
        return None
    if _credential_cut_short(raw, parsed):
        return None
    if scheme in _CRED_SCHEMES and "@" not in parsed.netloc:
        if scheme == "ss":
            return _parse_ss_legacy(raw)
        return None
    host, port = _url_host_port(parsed, 443)
    if not host:
        return None
    params = dict(urllib.parse.parse_qsl(parsed.query))
    # Transport word in the link refines the protocol label.
    net = (params.get("type") or params.get("net") or "").lower()
    if protocol == "vless" and net in ("grpc", "xhttp", "ws",
                                       "httpupgrade", "mkcp", "quic"):
        protocol = net
    sni = _first_name(params.get("sni"), params.get("host")) or (
        None if _is_ip(host) else host)
    name = urllib.parse.unquote(parsed.fragment) if parsed.fragment else None
    return _entry(protocol, host, port, sni=sni,
                  security=(params.get("security") or "").lower() or None,
                  name=name)


def _bracket(host):
    return f"[{host}]" if ":" in host else host


def _b64decode(body, urlsafe=False):
    """Lenient base64 (padding optional) -> text, or None."""
    try:
        padded = body + "=" * (-len(body) % 4)
        decode = base64.urlsafe_b64decode if urlsafe else base64.b64decode
        return decode(padded).decode("utf-8", "replace")
    except (ValueError, TypeError):  # binascii.Error is a ValueError
        return None


def _parse_ss_legacy(raw):
    """Legacy Shadowsocks link: ss://BASE64(method:password@host:port)#name.

    Before this, the whole base64 blob — password included — was taken
    as the host name and saved to the config (found by
    tests/test_links_fuzz.py). Only host and port are kept."""
    body, _, fragment = raw.split("://", 1)[1].partition("#")
    decoded = _b64decode(body.split("?", 1)[0].rstrip("/"))
    if not decoded:
        decoded = _b64decode(body.split("?", 1)[0].rstrip("/"), urlsafe=True)
    if not decoded or "@" not in decoded:
        return None
    hostport = decoded.rpartition("@")[2].strip()
    parsed = _urlparse("ss://x@" + hostport)
    host, port = _url_host_port(parsed, None)
    if not host or port is None:
        return None
    name = urllib.parse.unquote(fragment) if fragment else None
    return _entry("shadowsocks", host, port,
                  sni=None if _is_ip(host) else host, name=name)


def _parse_vmess(raw):
    body = raw.split("://", 1)[1].split("#", 1)[0]
    text = _b64decode(body)
    if text is None:
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    if not isinstance(obj, dict):  # e.g. a JSON list: used to raise
        return None
    host = obj.get("add")
    if isinstance(host, str):
        host = host.strip().strip("[]")
    port = obj.get("port")
    if isinstance(port, bool) or not isinstance(port, (int, str)):
        return None
    port = _port(str(port).strip())
    # Non-string host used to raise TypeError; a port like 70000 used to
    # be accepted as is.
    if not _valid_host(host) or port is None:
        return None
    net = str(obj.get("net") or "").lower()
    protocol = net if net in ("grpc", "xhttp", "ws", "httpupgrade") else "vmess"
    security = "tls" if str(obj.get("tls") or "").lower() == "tls" else None
    name = obj.get("ps") if isinstance(obj.get("ps"), str) else None
    return _entry(protocol, host, port,
                  sni=_first_name(obj.get("sni"), obj.get("host")) or (
                      None if _is_ip(host) else host),
                  security=security, name=name)


def _parse_awg(raw):
    """AmneziaWG vpn:// link: base64url of a WireGuard-style conf.

    Only the Endpoint host:port and the leading comment name are
    read; keys in the conf are dropped and never returned."""
    body = raw.split("://", 1)[1].split("#", 1)[0]
    conf = _b64decode(body, urlsafe=True)
    if conf is None:
        return None
    endpoint = name = None
    for line in conf.splitlines():
        line = line.strip()
        if line.startswith("#") and name is None:
            name = line.lstrip("#").strip() or None
        elif line.lower().startswith("endpoint") and "=" in line:
            # "=" check: an "Endpoint" line without one used to raise
            # IndexError.
            endpoint = line.split("=", 1)[1].strip()
    if not endpoint or ":" not in endpoint:
        return None
    host, _, port = endpoint.rpartition(":")
    host = host.strip("[]")
    port = _port(port)
    if not _valid_host(host) or port is None:
        return None
    return _entry("amneziawg", host, port, name=name)



def parse_entries(text):
    """Comma/whitespace separated entries -> (entries, invalid)."""
    if isinstance(text, (list, tuple)):
        # One argument or line may still hold several links
        # separated by spaces (two links pasted on one line).
        parts = []
        for item in text:
            item = item or ""
            if item.count("://") > 1 and len(item.split()) > 1:
                parts.extend(item.split())
            else:
                parts.append(item)
    else:
        # Split on commas/semicolons/newlines only where a new
        # link begins: config links can contain commas inside
        # JSON params (xmux), and splitting there corrupts them.
        parts = [p for p in re.split(
            r"[,;\n]+(?=\s*[a-zA-Z][a-zA-Z0-9+.-]*://)", text or "")
            if p.strip()]
        if len(parts) == 1 and parts[0].count("://") > 1:
            parts = parts[0].split()
    entries, invalid = [], []
    for part in parts:
        entry = parse_entry(part)
        if entry:
            entries.append(entry)
        elif part.strip():
            invalid.append(safe_preview(part))
    return entries, invalid

"""Scan tiers: quick (ordinary user), deep (professional), manual.

One measurement core, three depths. The quick tier is the ordinary
user's scan: the sites they actually use, short versions of the DNS/TLS
checks, a light UDP check (same endpoints, short timeout), a small
download — plain-language results, about a minute. The deep tier is
the existing full scan, plus the services group (registries,
dev/cloud consoles, SSH/git/SMTP). Manual runs the staged web
machinery (DNS -> TCP -> TLS -> HTTP) on targets the user types in.
"""

import re

# Quick tier: what an ordinary user actually opens.
QUICK_SITES = [
    # Social
    "instagram.com", "telegram.org", "whatsapp.com",
    "youtube.com", "x.com", "tiktok.com",
    # AI tools
    "chatgpt.com", "claude.ai", "gemini.google.com", "grok.com",
    # Everyday
    "google.com", "wikipedia.org", "mail.google.com",
]

# Groups the quick tier runs, in order. The server group runs in light
# mode inside a quick scan (health + page + TLS only, no transfers);
# the UDP group runs in light mode too (same STUN/QUIC endpoints, one
# attempt each, short timeout) so Hysteria2 and WireGuard get measured
# instead of showing "not measured" in the quick ranking.
QUICK_GROUPS = ["dns", "tls", "perf", "udp", "stability", "web", "server"]

QUICK_DOWN_BYTES = 500_000
QUICK_UP_BYTES = 100_000

_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")


def parse_manual_targets(text):
    """Parse the manual-test input.

    Comma-separated targets, each a domain with an optional :port
    (``example.com``, ``example.org:8443``). Returns
    ``(targets, invalid)`` where targets are ``(host, port)`` tuples
    (port 443 when omitted) and invalid are the entries that could not
    be used. Nothing here touches the network.
    """
    targets, invalid = [], []
    for raw in text.split(","):
        item = raw.strip()
        if not item:
            continue
        host, sep, port_s = item.rpartition(":")
        if sep:
            if not port_s.isdigit():
                invalid.append(item)
                continue
            port = int(port_s)
            if not 1 <= port <= 65535:
                invalid.append(item)
                continue
        else:
            host, port = item, 443
        if "." not in host or not _HOST_RE.match(host):
            invalid.append(item)
            continue
        targets.append((host, port))
    return targets, invalid

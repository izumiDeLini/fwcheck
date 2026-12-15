"""Test-group registry.

Each group is a module exposing:
    GROUP = {"id": str, "title": str}
    def run(ctx) -> dict   # raw results, JSON-serialisable

`ctx` carries the shared DiagLog and run options. Groups must never raise:
a failed probe is a result, not a crash.
"""

from . import dns_checks, expert, path, perf, server, services, stability, tls_sni, udp, web_steps

GROUPS = {
    dns_checks.GROUP["id"]: dns_checks,
    tls_sni.GROUP["id"]: tls_sni,
    perf.GROUP["id"]: perf,
    udp.GROUP["id"]: udp,
    web_steps.GROUP["id"]: web_steps,
    server.GROUP["id"]: server,
    services.GROUP["id"]: services,
    stability.GROUP["id"]: stability,
    path.GROUP["id"]: path,
    expert.GROUP["id"]: expert,
}

ORDER = ["dns", "tls", "perf", "udp", "stability", "web", "server", "services", "path", "expert"]

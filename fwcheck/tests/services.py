"""Group: registries, dev/cloud services, and plain protocols (deep only).

The deep scan is the professional's scan, so it covers what a
professional actually needs: package registries, dev/cloud consoles,
and the plain protocols (SSH, git, SMTP) that a tunnel must carry.
Evidence only — no new sub-score, like the web and server groups.

HTTPS targets reuse the staged web machinery (DNS -> TCP -> TLS ->
HTTP) from web_steps.check_site. SSH, git and SMTP are TCP connects
plus a banner read: an SSH banner starts with "SSH-"; SMTP answers
220 and, after EHLO, advertises STARTTLS; the git daemon sends no
banner, so a successful TCP connect is the check there.

Standard library only. Short timeouts, one attempt each, no retries.
"""

import socket

from .web_steps import check_site

GROUP = {"id": "services", "title": "Registries, dev services and protocols"}

TIMEOUT = 5.0

REGISTRIES = [
    "github.com", "gitlab.com", "registry.npmjs.org", "pypi.org",
    "hub.docker.com", "crates.io", "proxy.golang.org",
]

DEV_SERVICES = [
    "aws.amazon.com", "cloudflare.com",
    "console.cloud.google.com", "portal.azure.com",
]

SSH_HOST, SSH_PORT = "github.com", 22
GIT_HOST, GIT_PORT = "github.com", 9418
SMTP_HOST, SMTP_PORT = "smtp.gmail.com", 587


class _LineReader:
    """Buffered line reader over a socket (real or test fake)."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def readline(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                line, self.buf = self.buf, b""
                return line.decode("iso-8859-1", "replace")
            self.buf += chunk
            if len(self.buf) > 8192:
                break
        line, _, self.buf = self.buf.partition(b"\n")
        return line.decode("iso-8859-1", "replace").rstrip("\r")


def probe_ssh(log, timeout=TIMEOUT):
    """TCP connect to github.com:22 and read the SSH banner."""
    try:
        sock = socket.create_connection((SSH_HOST, SSH_PORT), timeout=timeout)
    except OSError as exc:
        log.info(f"services ssh: FAIL {type(exc).__name__}")
        return {"ok": False, "error": type(exc).__name__}
    try:
        sock.settimeout(timeout)
        banner = _LineReader(sock).readline()
        ok = banner.startswith("SSH-")
        log.info(f"services ssh: banner={banner[:60]!r} ok={ok}")
        return {"ok": ok, "banner": banner[:120]}
    except OSError as exc:
        log.info(f"services ssh: FAIL {type(exc).__name__}")
        return {"ok": False, "error": type(exc).__name__}
    finally:
        sock.close()


def probe_git(log, timeout=TIMEOUT):
    """TCP connect to github.com:9418. The git daemon sends no banner,
    so a successful connect is the check — the port is open."""
    try:
        sock = socket.create_connection((GIT_HOST, GIT_PORT), timeout=timeout)
    except OSError as exc:
        log.info(f"services git: FAIL {type(exc).__name__}")
        return {"ok": False, "error": type(exc).__name__}
    sock.close()
    log.info("services git: connect ok")
    return {"ok": True}


def probe_smtp(log, timeout=TIMEOUT):
    """TCP connect to smtp.gmail.com:587, read the 220 banner, EHLO,
    and check whether STARTTLS is advertised (and answers 220)."""
    try:
        sock = socket.create_connection((SMTP_HOST, SMTP_PORT), timeout=timeout)
    except OSError as exc:
        log.info(f"services smtp: FAIL {type(exc).__name__}")
        return {"ok": False, "error": type(exc).__name__}
    try:
        sock.settimeout(timeout)
        reader = _LineReader(sock)
        banner = reader.readline()
        ok = banner.startswith("220")
        log.info(f"services smtp: banner={banner[:60]!r} ok={ok}")
        advertised, starttls_ok = None, None
        if ok:
            sock.sendall(b"EHLO fwcheck\r\n")
            lines = []
            for _ in range(20):  # EHLO reply: 250-... lines, then 250 ...
                line = reader.readline()
                if not line:
                    break
                lines.append(line)
                if len(line) >= 4 and line[3] == " ":
                    break
            advertised = any("STARTTLS" in line for line in lines)
            log.info(f"services smtp: STARTTLS advertised={advertised}")
            if advertised:
                sock.sendall(b"STARTTLS\r\n")
                starttls_ok = reader.readline().startswith("220")
                log.info(f"services smtp: STARTTLS ok={starttls_ok}")
        return {"ok": ok, "banner": banner[:120],
                "starttls_advertised": advertised, "starttls_ok": starttls_ok}
    except OSError as exc:
        log.info(f"services smtp: FAIL {type(exc).__name__}")
        return {"ok": False, "error": type(exc).__name__}
    finally:
        sock.close()


def run(ctx):
    log = ctx.log
    https = {host: check_site(host, log) for host in REGISTRIES + DEV_SERVICES}
    ssh = probe_ssh(log)
    git = probe_git(log)
    smtp = probe_smtp(log)
    summary = {
        "registries_reachable": sum(
            1 for h in REGISTRIES if https[h]["verdict"] == "reachable"),
        "registries_total": len(REGISTRIES),
        "dev_reachable": sum(
            1 for h in DEV_SERVICES if https[h]["verdict"] == "reachable"),
        "dev_total": len(DEV_SERVICES),
        "ssh_ok": bool(ssh.get("ok")),
        "git_ok": bool(git.get("ok")),
        "smtp_ok": bool(smtp.get("ok")),
        "smtp_starttls": smtp.get("starttls_advertised"),
    }
    log.info(f"services summary: {summary}")
    return {"https": https, "ssh": ssh, "git": git, "smtp": smtp,
            "summary": summary}

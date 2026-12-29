"""User configuration (~/.fwcheck/config.json).

Settings: "My server" (control-server URL), the log folder where
result files go, and the file mode — replace the previous result
files, or keep each run beside the others named by date/time
(v0.8.5, the maintainer's request). The server group uses My server for every
scan; without it, no control-server probes run.

Saving a server URL requires proof it answers: the URL must be a valid
http(s) URL *and* answer GET /health with {"status": "ok"}. An address
alone is not enough — the measurement service has to run on the server,
or the server group would report unreachable on every scan.
"""

import getpass
import json
import os
import platform
from urllib.parse import urlparse

from .diaglog import DiagLog
from .tests import server as server_mod

DEFAULT_URL = server_mod.DEFAULT_URL
CONFIG_FILENAME = "config.json"


def config_path(state_dir=None):
    if state_dir is None:
        state_dir = os.path.expanduser("~/.fwcheck")
    return os.path.join(state_dir, CONFIG_FILENAME)


def load_config(state_dir=None):
    """The saved config, or {} when there is none (or it is broken)."""
    try:
        with open(config_path(state_dir), encoding="utf-8") as fh:
            cfg = json.load(fh)
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


def save_config(cfg, state_dir=None):
    path = config_path(state_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2, ensure_ascii=False)
    return path


def validate_server_url(url):
    """An http(s) URL with a host. Nothing else is attempted."""
    if not isinstance(url, str):
        return False
    url = url.strip()
    if " " in url:
        return False
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def resolve_server_url(explicit=None, state_dir=None):
    """Precedence: --server-url flag, then the saved My server, then default."""
    if explicit:
        return explicit
    saved = load_config(state_dir).get("server_url")
    if saved:
        return saved
    return DEFAULT_URL


def set_server_url(url, state_dir=None):
    """Validate + live-check a My-server URL, then save it.

    Returns (ok, message): ok is True only when the URL is valid and
    answers /health. Nothing is saved on failure.
    """
    url = url.strip() if isinstance(url, str) else ""
    if not validate_server_url(url):
        return False, "invalid"
    health = server_mod.health_check(url.rstrip("/"), DiagLog(None))
    if not health.get("ok"):
        detail = health.get("error") or f"health HTTP {health.get('status')}"
        return False, detail
    cfg = load_config(state_dir)
    cfg["server_url"] = url.rstrip("/")
    save_config(cfg, state_dir)
    return True, "saved"


def server_enabled(state_dir=None):
    """My-server toggle (v0.9.4): default on when a server is set.
    When off, scans run only on the user's own internet — no
    control-server probes at all."""
    return load_config(state_dir).get("server_enabled", True) is not False


def set_server_enabled(enabled, state_dir=None):
    cfg = load_config(state_dir)
    cfg["server_enabled"] = bool(enabled)
    save_config(cfg, state_dir)
    return bool(enabled)


def clear_server_url(state_dir=None):
    """Forget the saved My server; scans go back to the default."""
    cfg = load_config(state_dir)
    if "server_url" in cfg:
        del cfg["server_url"]
        save_config(cfg, state_dir)
    return True


# --- log folder + file mode (v0.8.5) ---------------------------------

FILE_MODES = ("replace", "timestamped")


def log_dir(state_dir=None):
    """Folder result files go to, or None for the default state dir."""
    saved = load_config(state_dir).get("log_dir")
    return saved or None


def set_log_dir(path, state_dir=None):
    """Validate + create the log folder, then save it.

    Returns (ok, detail): ok only when the folder exists (created if
    needed) and is writable. Empty path clears back to the default.
    """
    path = path.strip() if isinstance(path, str) else ""
    cfg = load_config(state_dir)
    if not path:
        cfg.pop("log_dir", None)
        save_config(cfg, state_dir)
        return True, "cleared"
    expanded = os.path.abspath(os.path.expanduser(path))
    try:
        os.makedirs(expanded, exist_ok=True)
        probe = os.path.join(expanded, ".fwcheck-write-test")
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("ok")
        os.remove(probe)
    except OSError as exc:
        return False, type(exc).__name__
    cfg["log_dir"] = expanded
    save_config(cfg, state_dir)
    return True, expanded


def file_mode(state_dir=None):
    """'replace' (default) or 'timestamped' result files."""
    saved = load_config(state_dir).get("file_mode")
    return saved if saved in FILE_MODES else "replace"


def set_file_mode(mode, state_dir=None):
    if mode not in FILE_MODES:
        return False
    cfg = load_config(state_dir)
    cfg["file_mode"] = mode
    save_config(cfg, state_dir)
    return True


def log_dir_example(system=None, environ=None):
    """Example log-folder path for THIS platform (v0.8.6).

    Field bug: the Settings prompt showed the Termux path
    ~/storage/shared/test on every platform, confusing desktop
    users. Termux/Android gets the shared-storage path, Windows a
    Documents path, macOS/Linux ~/Documents/fwcheck.
    """
    environ = os.environ if environ is None else environ
    system = platform.system() if system is None else system
    if environ.get("TERMUX_VERSION") or "com.termux" in environ.get("PREFIX", ""):
        return "~/storage/shared/test"
    if system == "Windows":
        try:
            user = getpass.getuser()
        except Exception:
            user = "you"
        return rf"C:\Users\{user}\Documents\fwcheck"
    return "~/Documents/fwcheck"


# --- my protocols entries (v0.10.1) ----------------------------------
# Sanitized endpoints only (protocol/host/port/sni/name): share-link
# credentials are parsed away in myprotocols.parse_entry and must
# never be written to disk.

def my_protocols(state_dir=None):
    saved = load_config(state_dir).get("my_protocols")
    return saved if isinstance(saved, list) else []


def set_my_protocols(entries, state_dir=None):
    cfg = load_config(state_dir)
    cfg["my_protocols"] = entries
    save_config(cfg, state_dir)
    return entries

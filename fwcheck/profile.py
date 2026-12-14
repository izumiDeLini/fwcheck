"""The firewall profile: the machine-readable result of a scan.

Schema v1 (docs/profile-format.md). Deliberately free of identity: no
public IP, no hostnames of the user, nothing that names a person. Sharing
a profile is always the user's explicit choice.
"""

import datetime
import json
import platform

from . import PROFILE_SCHEMA, __version__


def build(results, scores, mode, meta_extra=None, tier=None):
    profile = {
        "schema": PROFILE_SCHEMA,
        "tool": {"name": "fwcheck", "version": __version__},
        "created_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "environment": {
            "os": platform.system(),
            "os_release": platform.release(),
            "python": platform.python_version(),
            "admin": bool(meta_extra and meta_extra.get("admin")),
        },
        "mode": mode,
        "scores": scores,
        "results": results,
    }
    if tier:
        # Which depth produced this profile: "quick", "full" or "manual".
        profile["tier"] = tier
    if meta_extra:
        profile["environment"].update(
            {k: v for k, v in meta_extra.items() if k != "admin"}
        )
    return profile


def touch(profile):
    """Refresh version stamp after merging into an existing profile.

    Bug (field, 2026-12-14): the gaming check merged its result into
    the previous scan's profile, so the exported log still showed
    the old tool version (0.8.1 after running 0.8.2). Any merge or
    update must refresh tool.version and updated_at; created_at
    stays the original scan time.
    """
    profile.setdefault("tool", {"name": "fwcheck"})
    profile["tool"]["version"] = __version__
    profile["updated_at"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    return profile


def save(profile, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(profile, fh, indent=2, ensure_ascii=False)
    return path


def timestamped_filename(profile):
    """fwcheck-YYYYMMDD-HHMMSS.json from the profile's own time.

    Used when the user picks 'keep each run beside the previous
    ones' in Settings (file_mode=timestamped, v0.8.5).
    """
    stamp = profile.get("updated_at") or profile["created_at"]
    digits = "".join(c for c in stamp if c.isdigit())
    return f"fwcheck-{digits[:8]}-{digits[8:14]}.json"


def history_filename(profile):
    """Timestamped archive name for one scan, from its own created_at."""
    stamp = profile["created_at"].replace(":", "").replace("-", "").replace("T", "-")
    stamp = stamp.split("+")[0].split(".")[0]
    return f"profile-{stamp}.json"


def save_history(profile, state_dir):
    """Keep every scan: history/<timestamp>.json next to last-profile."""
    import os

    hist_dir = os.path.join(state_dir, "history")
    os.makedirs(hist_dir, exist_ok=True)
    path = os.path.join(hist_dir, history_filename(profile))
    return save(profile, path)


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

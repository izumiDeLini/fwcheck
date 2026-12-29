"""Run comparison: what changed between two saved profiles.

    fwcheck.py --compare OLD.json NEW.json

Prints a concise diff: the mode, the sub-scores, every method whose
status or score moved (with the ones that started or stopped working
first), the core recommendation, My protocols entries, and the
Gaming / Server verdicts. Only measured values are compared; nothing
is inferred. Watch mode (--watch) uses the same diff between
consecutive runs.

Profiles saved before the expert per-protocol log existed (no
"methods" section) get their method statuses recomputed from their
own measurements with the current formulas; the output says so.
"""

from . import profile as profile_mod, ranking

WORKING = "works"


def _fmt(value):
    return "—" if value is None else str(value)


def _fmt_run(value):
    return "not run" if value is None else str(value)


def _methods(profile):
    """{id: row} with label/status/score, and whether it was recomputed."""
    rows = profile.get("methods")
    recomputed = False
    if not isinstance(rows, list) or not rows:
        has_results = bool(profile.get("results"))
        rows = ranking.method_details(profile) if has_results else []
        recomputed = has_results
    out = {}
    for row in rows:
        if isinstance(row, dict) and row.get("id"):
            out[row["id"]] = row
    return out, recomputed


def _core_line(profile):
    core = profile.get("core")
    if isinstance(core, dict) and core.get("line"):
        return core["line"]
    return None


def _proto_key(row):
    return f"{row.get('protocol')} {row.get('host')}:{row.get('port')}"


def _gaming(profile):
    g = profile.get("gaming")
    return g.get("verdict") if isinstance(g, dict) else None


def _server(profile):
    s = profile.get("server_mode")
    if isinstance(s, dict):
        lines = s.get("verdict") or []
        return lines[0] if lines else None
    return None


def _stamp(profile):
    return profile.get("updated_at") or profile.get("created_at")


def diff_profiles(old, new):
    """Structured diff of two profile dicts (JSON-serialisable)."""
    diff = {
        "old": {"time": _stamp(old), "tier": old.get("tier")},
        "new": {"time": _stamp(new), "tier": new.get("tier")},
        "mode": None, "scores": [], "methods": [],
        "now_working": [], "stopped_working": [], "only_in_one": 0,
        "recomputed": [], "core": None, "my_protocols": [],
        "gaming": None, "server_mode": None,
    }
    if old.get("mode") != new.get("mode"):
        diff["mode"] = [old.get("mode"), new.get("mode")]

    old_scores = old.get("scores") or {}
    new_scores = new.get("scores") or {}
    for name in list(old_scores) + [k for k in new_scores if k not in old_scores]:
        a, b = old_scores.get(name), new_scores.get(name)
        if a != b:
            diff["scores"].append([name, a, b])

    old_m, old_re = _methods(old)
    new_m, new_re = _methods(new)
    if old_re:
        diff["recomputed"].append("old")
    if new_re:
        diff["recomputed"].append("new")
    order = list(new_m) + [k for k in old_m if k not in new_m]
    for mid in order:
        a, b = old_m.get(mid), new_m.get(mid)
        if a is None or b is None:
            diff["only_in_one"] += 1
            continue
        if (a.get("status"), a.get("score")) == (b.get("status"), b.get("score")):
            continue
        row = {"id": mid, "label": b.get("label") or a.get("label") or mid,
               "old_status": a.get("status"), "new_status": b.get("status"),
               "old_score": a.get("score"), "new_score": b.get("score")}
        diff["methods"].append(row)
        if b.get("status") == WORKING and a.get("status") != WORKING:
            diff["now_working"].append(row["label"])
        elif a.get("status") == WORKING and b.get("status") != WORKING:
            diff["stopped_working"].append(
                f"{row['label']} (now {_state(b.get('status'), b.get('score'))})")

    old_core, new_core = _core_line(old), _core_line(new)
    if old_core != new_core and (old_core or new_core):
        diff["core"] = [old_core, new_core]

    old_p = {_proto_key(r): r for r in
             ((old.get("my_protocols") or {}).get("results") or [])}
    new_p = {_proto_key(r): r for r in
             ((new.get("my_protocols") or {}).get("results") or [])}
    for key in list(new_p) + [k for k in old_p if k not in new_p]:
        a, b = old_p.get(key), new_p.get(key)
        sa = (a.get("status"), a.get("score")) if a else (None, None)
        sb = (b.get("status"), b.get("score")) if b else (None, None)
        if sa != sb:
            diff["my_protocols"].append(
                {"entry": key, "old_status": sa[0], "old_score": sa[1],
                 "new_status": sb[0], "new_score": sb[1]})

    # A section the new run did not measure is not a change: the old
    # profile may carry a merged Gaming/Server result while the new
    # scan never ran that check (field run 2026-12-27: "dont_queue → —").
    if _gaming(new) is not None and _gaming(old) != _gaming(new):
        diff["gaming"] = [_gaming(old), _gaming(new)]
    if _server(new) is not None and _server(old) != _server(new):
        diff["server_mode"] = [_server(old), _server(new)]
    return diff


def has_changes(diff):
    return bool(diff["mode"] or diff["scores"] or diff["methods"]
                or diff["core"] or diff["my_protocols"] or diff["gaming"]
                or diff["server_mode"])


def _state(status, score):
    if status is None and score is None:
        return "absent"
    return f"{status or '?'} {_fmt(score)}"


def render_diff(diff, header=True):
    """Concise human-readable diff."""
    lines = []
    if header:
        lines.append("Run comparison")
        lines.append(f"  old: {_fmt(diff['old']['time'])}"
                     + (f" ({diff['old']['tier']})" if diff["old"]["tier"] else ""))
        lines.append(f"  new: {_fmt(diff['new']['time'])}"
                     + (f" ({diff['new']['tier']})" if diff["new"]["tier"] else ""))
    if not has_changes(diff):
        lines.append("No changes: same mode, sub-scores, method statuses and verdicts.")
        return "\n".join(lines)
    if diff["mode"]:
        lines.append(f"Mode: {_fmt(diff['mode'][0])} → {_fmt(diff['mode'][1])}")
    if diff["scores"]:
        lines.append("Sub-scores:")
        for name, a, b in diff["scores"]:
            delta = ""
            if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                delta = f" ({b - a:+g})"
            lines.append(f"  {name}: {_fmt(a)} → {_fmt(b)}{delta}")
    else:
        lines.append("Sub-scores: unchanged")
    if diff["now_working"]:
        lines.append("Now rated works: " + ", ".join(diff["now_working"]))
    if diff["stopped_working"]:
        lines.append("No longer rated works: " + ", ".join(diff["stopped_working"]))
    if diff["methods"]:
        lines.append(f"Methods changed ({len(diff['methods'])}):")
        for row in diff["methods"]:
            lines.append(
                f"  {row['label']}: {_state(row['old_status'], row['old_score'])}"
                f" → {_state(row['new_status'], row['new_score'])}")
    else:
        lines.append("Methods: no status or score changes")
    if diff["only_in_one"]:
        lines.append(f"  ({diff['only_in_one']} deep-only method(s) appear in "
                     "only one run and were not compared)")
    if diff["recomputed"]:
        which = ("old and new profiles" if len(diff["recomputed"]) == 2
                 else diff["recomputed"][0] + " profile")
        lines.append(f"  (method statuses for the {which} were recomputed "
                     "from the saved measurements: saved before the "
                     "per-method log existed)")
    if diff["core"]:
        lines.append(f"Core: {_fmt(diff['core'][0])} → {_fmt(diff['core'][1])}")
    if diff["my_protocols"]:
        lines.append("My protocols:")
        for row in diff["my_protocols"]:
            lines.append(
                f"  {row['entry']}: {_state(row['old_status'], row['old_score'])}"
                f" → {_state(row['new_status'], row['new_score'])}")
    if diff["gaming"]:
        lines.append(f"Gaming check: {_fmt_run(diff['gaming'][0])} → {_fmt_run(diff['gaming'][1])}")
    if diff["server_mode"]:
        lines.append(f"Server mode: {_fmt_run(diff['server_mode'][0])} → "
                     f"{_fmt_run(diff['server_mode'][1])}")
    return "\n".join(lines)


def compare_files(old_path, new_path):
    """Load two profile files and return the rendered diff."""
    old = profile_mod.load(old_path)
    new = profile_mod.load(new_path)
    return render_diff(diff_profiles(old, new))

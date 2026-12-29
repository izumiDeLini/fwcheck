"""Suggested settings from a saved profile, in a copy-pastable form.

    fwcheck.py --suggest PROFILE.json

The ranking view and the report already name the best method and
core. What they do not print is the recipe parameters stored in the
profile — above all the camouflage SNI candidates: the allowed names
that actually completed a TLS handshake in that run, which is what a
REALITY setup needs. This prints the top-ranked methods, the core, the
recipe engine's picks with their measured parameters, and the
advisories as plain `key = value  # why` lines that can be pasted
into notes or an issue.

Nothing here is invented: every value comes from the profile's own
measurements (or the documented recipe/ranking formulas applied to
them). No server address, port, key, UUID or password is printed —
the profile does not hold credentials, and your own endpoints from
My protocols appear by protocol only.
"""

from . import ranking, recipes as recipes_mod

TOP_METHODS = 3
TOP_RECIPES = 3


def _join(value):
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value)
    return str(value)


def _method_rows(profile):
    rows = profile.get("methods")
    if isinstance(rows, list) and rows:
        return [r for r in rows if isinstance(r, dict)], False
    if profile.get("results"):
        return ranking.method_details(profile), True
    return [], False


def suggest(profile):
    """Lines of the suggestion block (list of str)."""
    stamp = profile.get("updated_at") or profile.get("created_at") or "?"
    tier = profile.get("tier") or "?"
    version = (profile.get("tool") or {}).get("version") or "?"
    lines = [
        f"# fwcheck suggestion — profile from {stamp} ({tier} scan, fwcheck {version})",
        "# Every value below traces to a measurement in this profile.",
        "# No server address, port, key or password is included.",
    ]
    if profile.get("mode"):
        lines.append(f"network.mode = {profile['mode']}")

    rows, recomputed = _method_rows(profile)
    scored = [r for r in rows if r.get("score") is not None]
    if recomputed:
        lines.append("# (method scores recomputed from this profile's "
                     "measurements; it predates the saved per-method log)")
    if not scored:
        lines.append("# No method could be scored: the groups that score "
                     "methods did not run. Run a quick or deep scan first.")
    for n, row in enumerate(scored[:TOP_METHODS], 1):
        lines.append(f"method.{n} = {row['id']}  # {row.get('label', row['id'])}: "
                     f"{row.get('status', row.get('verdict', '?'))} "
                     f"{row['score']}/100 [{row.get('core', '?')}]")
    if scored and scored[0]["score"] < 40:
        lines.append("# Warning: even the top method scored below 40 (poor) "
                     "on this network; treat these as least-bad options.")

    core = profile.get("core")
    if not (isinstance(core, dict) and core.get("core")) and profile.get("results"):
        core = ranking.recommend_core(ranking.rank_methods(profile))
    if isinstance(core, dict) and core.get("core"):
        lines.append(f"core = {core['core']}  # {core.get('reason', '')}".rstrip())

    recs = profile.get("recipes")
    if not (isinstance(recs, dict) and recs.get("recommendations")) and profile.get("results"):
        recs = recipes_mod.recommend(profile)
    recs = recs if isinstance(recs, dict) else {}
    for n, rec in enumerate((recs.get("recommendations") or [])[:TOP_RECIPES], 1):
        reason = (rec.get("reasons") or [""])[0]
        lines.append(f"recipe.{n} = {rec['id']}  # {rec.get('confidence', '?')}: {reason}")
        params = rec.get("params") or {}
        for key, value in params.items():
            if value in (None, "", [], {}):
                continue
            note = ""
            if key == "camouflage_sni_candidates":
                note = "  # allowed names that completed TLS in this run"
            elif key == "transports":
                note = ("  # order is field experience (Iran, Dec 2026), "
                        "not measured here")
            lines.append(f"recipe.{n}.{key} = {_join(value)}{note}")
        for note in rec.get("notes") or []:
            lines.append(f"#   recipe.{n}: {note}")
    for adv in recs.get("advisories") or []:
        lines.append(f"# advisory: {adv}")

    own = (profile.get("my_protocols") or {}).get("results") or []
    working = [r for r in own if r.get("status") == "works"]
    if working:
        best = working[0]
        lines.append(f"own.best_protocol = {best.get('protocol')}  # your own "
                     f"endpoint measured {best.get('score')}/100 in My protocols")
    return lines


def render(profile):
    return "\n".join(suggest(profile))

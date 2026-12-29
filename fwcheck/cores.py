"""Core recommendation: Xray, sing-box, either, or an app.

Split out of ranking.py (behaviour unchanged); ranking re-exports
recommend_core and _CORE_TAG.
"""


# --- Core recommendation (roadmap phase 3, v0.8.3) -------------------
# Which core should the user run: Xray, sing-box, or either? Derived
# from the ranked methods, never guessed: the recommended core must
# be able to run the best method(s). Core facts (Project X / sing-box
# docs, studied 2026-12-14): Xray-only strengths are REALITY+XHTTP,
# VLESS encryption (mlkem768x25519plus — sing-box has no VLESS
# encryption field and no XHTTP transport), and mKCP. sing-box-only:
# Hysteria2, TUIC, ShadowTLS, AnyTLS, NaiveProxy. Both cores run
# VLESS+TCP/gRPC+REALITY (without mlkem), Shadowsocks 2022, Trojan,
# VMess, WS/HTTPUpgrade, WireGuard. AmneziaWG is app-specific
# (Throne/Amnezia apps), in neither core's mainstream clients.

_CORE_TAG = {"xray": "[Xray]", "sing-box": "[sing-box]",
             "both": "[both]", "app": "[app]"}


def recommend_core(rows):
    """Best core for this ranking: {core, line, reason, based_on}.

    Looks at the methods tied at the top score. If any of them needs
    Xray and none needs sing-box, Xray (and vice versa). If the top
    is shared by both cores, either works and the reason names the
    deciding factor. If the top method is app-specific
    (AmneziaWG), neither core is the answer — say so.
    Returns None when nothing was measured.
    """
    scored = [r for r in rows if r["score"] is not None]
    if not scored:
        return None
    top_score = scored[0]["score"]
    top = [r for r in scored if r["score"] == top_score]
    based_on = [r["id"] for r in top]
    labels = ", ".join(r["label"] for r in top[:3])
    cores = {r.get("core", "both") for r in top}
    if cores == {"app"}:
        return {"core": "app", "based_on": based_on,
                "line": "Best core for you: neither — use the app",
                "reason": f"your top method ({labels}) is app-specific "
                          "(Throne/Amnezia apps); Xray and sing-box "
                          "clients do not run it"}
    needs_xray = "xray" in cores
    needs_sing = "sing-box" in cores
    if needs_xray and not needs_sing:
        if any(r["id"].startswith("vless-reality") for r in top):
            reason = (f"your top methods ({labels}) need Xray's XHTTP "
                      "and VLESS encryption (mlkem); sing-box has "
                      "neither and cannot run them")
        else:
            reason = (f"your top method ({labels}) is Xray-only; "
                      "sing-box cannot run it")
        return {"core": "xray", "based_on": based_on,
                "line": "Best core for you: Xray", "reason": reason}
    if needs_sing and not needs_xray:
        return {"core": "sing-box", "based_on": based_on,
                "line": "Best core for you: sing-box",
                "reason": f"your top method ({labels}) is sing-box-only; "
                          "Xray does not implement it"}
    # Top method(s) run on both cores (or split across them).
    return {"core": "either", "based_on": based_on,
            "line": "Best core for you: either Xray or sing-box",
            "reason": f"your top method ({labels}) runs on both cores; "
                      "decide by what else you want — Xray for "
                      "REALITY+XHTTP and VLESS encryption, sing-box "
                      "for Hysteria2/TUIC/ShadowTLS"}

"""Interactive menu (x-ui style) + non-interactive flag mode.

Menu structure (design doc v0.3; Server added phase 4, v0.8.4):
    Main: 1. Personal  2. Server  3. Settings  0. Exit
    Personal: 1. Quick scan  2. Deep scan  3. My protocols
              4. Gaming check  5. Manual test  6. Last results
    Settings: 1. My server  2. My server on/off  3. Log folder
              4. Result files  5. Guide

The menu is the default interface; engineers can bypass it:
    fwcheck.py --quick [--json out.json] [--log run.log]
    fwcheck.py --full

Project content is English-only for now (the i18n layer stays in place
so translations can be added without touching the engine).
"""

import argparse
import os
from types import SimpleNamespace

from . import config, gaming, myprotocols, profile as profile_mod, ranking, recipes, report, scoring, servermode, tiers, ui
from .diaglog import DiagLog
from .i18n import text
from .tests import GROUPS, ORDER

LANG = "en"
STATE_DIR = os.path.expanduser(
    os.environ.get("FWCHECK_STATE_DIR", "~/.fwcheck"))
LAST_PROFILE = os.path.join(STATE_DIR, "last-profile.json")


def is_admin():
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def run_groups(group_ids, log_path=None, debug=False, server_url=None,
               quick=False, tier="full", sites=None):
    log = DiagLog(log_path, debug=debug)
    base = config.resolve_server_url(server_url, STATE_DIR)
    # My-server toggle (v0.9.4): disabled = own internet only, no
    # control-server probes. An explicit --server-url overrides.
    server_on = bool(base) and (bool(server_url) or config.server_enabled(STATE_DIR))
    if not server_on and "server" in group_ids:
        group_ids = [g for g in group_ids if g != "server"]
    print(text(LANG, "scan_server_on" if server_on else "scan_server_off",
               url=base))
    log.info(f"scan start groups={group_ids} tier={tier} admin={is_admin()} server={base}")
    results = {}
    progress = ui.Progress(len(group_ids))
    for gid in group_ids:
        progress.start(gid)
        ctx_sites = sites
        if quick and gid == "web" and sites is None:
            ctx_sites = tiers.QUICK_SITES
        ctx = SimpleNamespace(log=log, lang=LANG, admin=is_admin(),
                              server_url=base, quick=quick, sites=ctx_sites)
        try:
            results[gid] = GROUPS[gid].run(ctx)
            progress.done(gid, ok=True)
        except Exception as exc:  # a group must never kill the scan
            log.error(f"group {gid} crashed: {type(exc).__name__}: {exc}")
            results[gid] = {"error": type(exc).__name__}
            progress.done(gid, ok=False)
    progress.finish()
    scores = scoring.compute(results)
    mode = scoring.mode_label(results, scores)
    prof = profile_mod.build(results, scores, mode, {"admin": is_admin()}, tier=tier)
    prof["server_enabled"] = server_on
    prof["recipes"] = recipes.recommend(prof)
    prof["core"] = ranking.recommend_core(ranking.rank_methods(prof))
    # Expert per-protocol log (v0.10.0): status/reason/caps/sub-scores
    # for every method, deep-only rows only on deep scans.
    prof["methods"] = ranking.method_details(prof)
    log.info(f"scan done mode={mode} scores={scores}")
    log.close()
    return prof


_RUN_STAMP = None


def _start_run():
    """Capture this run's timestamp for the result file name.

    v0.8.7: one JSON result file per run is enough (the maintainer's call) —
    menu flows no longer write a separate diagnostic .log. The
    diagnostic trail still exists in memory, and scripts can ask
    for it explicitly with --log.
    """
    global _RUN_STAMP
    import datetime

    _RUN_STAMP = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    return _RUN_STAMP


def _export(prof):
    """Save the profile: last-profile pointer always updated (Last
    results keeps working), plus the user's chosen folder/mode."""
    os.makedirs(STATE_DIR, exist_ok=True)
    profile_mod.save(prof, LAST_PROFILE)
    profile_mod.save_history(prof, STATE_DIR)
    print(text(LANG, "saved_profile", path=LAST_PROFILE))
    folder = config.log_dir(STATE_DIR)
    if config.file_mode(STATE_DIR) == "timestamped":
        target_dir = folder or STATE_DIR
        os.makedirs(target_dir, exist_ok=True)
        name = (f"fwcheck-{_RUN_STAMP}.json" if _RUN_STAMP
                else profile_mod.timestamped_filename(prof))
        path = os.path.join(target_dir, name)
        profile_mod.save(prof, path)
        print(text(LANG, "saved_profile_copy", path=path))
    elif folder:
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "last-profile.json")
        profile_mod.save(prof, path)
        print(text(LANG, "saved_profile_copy", path=path))


def _show(prof):
    print()
    if prof.get("tier") == "quick":
        print(report.render_quick(prof, LANG))
    else:
        print(report.render(prof, LANG))
    print()


def _load_last():
    if os.path.exists(LAST_PROFILE):
        try:
            return profile_mod.load(LAST_PROFILE)
        except Exception:
            return None
    return None


def _pause():
    input(text(LANG, "press_enter"))


class _Back(Exception):
    """User cancelled a form (empty Enter or 0): back to the menu,
    nothing saved. Raised by _ask, caught by the menu loops."""


def _ask(prompt, cancel_empty=True):
    """Form prompt with a way out (v0.9.2 field bug: a form with
    no way back). Empty Enter or "0" raises _Back, unless empty
    already means something (clear/default) — then only "0" backs
    out and empty keeps its meaning."""
    raw = input(prompt).strip()
    if raw == "0" or (cancel_empty and not raw):
        raise _Back
    return raw



def _show_ranking(prof=None):
    """Render the ranked methods. Called with the just-saved profile
    right after a scan, and with no argument by Last results (which
    loads the last profile from disk). Both paths use the same
    rank_methods + render_ranking — one computation, two call sites."""
    if prof is None:
        prof = _load_last()
    if not prof:
        print(text(LANG, "ranking_no_profile"))
        return
    print()
    print(ranking.render_ranking(ranking.rank_methods(prof)))
    if prof.get("my_protocols"):
        print(myprotocols.render(prof["my_protocols"]))
        print()
    if prof.get("gaming"):
        print(gaming.verdict_line(prof["gaming"]))
    if prof.get("server_mode"):
        print(servermode.verdict_line(prof["server_mode"]))
    print()


def _manual_scan():
    """Prompt for targets until the user gives usable ones or goes back."""
    while True:
        print(text(LANG, "manual_example"))
        raw = _ask(text(LANG, "manual_prompt"))
        targets, invalid = tiers.parse_manual_targets(raw)
        if invalid:
            print(text(LANG, "manual_invalid", items=", ".join(invalid)))
            continue
        if not targets:
            continue
        _start_run()
        return run_groups(["web"], tier="manual", sites=targets)


def _gaming_check(log_path=None):
    """Phase 2: decisive pre-match verdict on the active connection.

    Merges the result into the last profile (own 'gaming' section) so
    the exported log carries it; creates a minimal profile if no scan
    has run yet.
    """
    print(text(LANG, "gaming_running"))
    _start_run()
    log = DiagLog(log_path)
    try:
        result = gaming.run(log)
    finally:
        log.close()
    print()
    print(gaming.render(result))
    prof = _load_last() or profile_mod.build(
        {}, {}, "gaming-check", {"admin": is_admin()}, tier="gaming")
    prof["gaming"] = result
    profile_mod.touch(prof)  # merged profile: refresh version stamp
    _export(prof)
    return prof


def _server_check(log_path=None):
    """Phase 4: test this machine's firewall as a server.

    Merges into the last profile ('server_mode' section), same
    pattern as the gaming check; minimal profile if no scan yet.
    """
    print(text(LANG, "server_running"))
    _start_run()
    log = DiagLog(log_path)
    try:
        result = servermode.run(log)
    finally:
        log.close()
    print()
    print(servermode.render(result))
    prof = _load_last() or profile_mod.build(
        {}, {}, "server-check", {"admin": is_admin()}, tier="server")
    prof["server_mode"] = result
    profile_mod.touch(prof)
    _export(prof)
    return prof


def _my_protocols_check(entries=None, log_path=None):
    """My protocols (v0.10.1): deep per-protocol test of the user's
    own endpoints. Entries from the prompt/CLI are saved sanitized
    (no credentials); empty input reuses the saved ones."""
    if entries is None:
        saved = config.my_protocols(STATE_DIR)
        if saved:
            print(text(LANG, "myproto_saved", entries=", ".join(
                f"{e.get('protocol')} {e.get('host')}:{e.get('port')}"
                for e in saved)))
        print(text(LANG, "myproto_example"))
        raw = _ask(text(LANG, "myproto_prompt"), cancel_empty=False)
        if raw:
            entries, invalid = myprotocols.parse_entries(raw)
            if invalid:
                print(text(LANG, "myproto_invalid",
                           items=", ".join(invalid)))
            if not entries:
                return None
            config.set_my_protocols(
                [{k: e.get(k) for k in ("protocol", "host", "port",
                                        "sni", "transport", "name",
                                        "control_url")}
                 for e in entries], STATE_DIR)
        else:
            entries = [myprotocols.parse_entry(
                f"{e.get('host')}:{e.get('port')}+{e.get('protocol')}")
                if not e.get("control_url") else
                myprotocols.parse_entry(e["control_url"])
                for e in saved]
            entries = [e for e in entries if e]
            # Restore saved SNI/name the re-parse cannot know.
            for entry, saved_e in zip(entries, saved):
                entry["sni"] = saved_e.get("sni") or entry.get("sni")
                entry["name"] = saved_e.get("name")
                if saved_e.get("sni"):
                    entry["tls_expected"] = True
            if not entries:
                print(text(LANG, "myproto_none"))
                return None
    print(text(LANG, "myproto_running"))
    _start_run()
    log = DiagLog(log_path)
    try:
        result = myprotocols.run(entries, log)
    finally:
        log.close()
    print()
    print(myprotocols.render(result))
    prof = _load_last() or profile_mod.build(
        {}, {}, "my-protocols", {"admin": is_admin()}, tier="my-protocols")
    prof["my_protocols"] = result
    profile_mod.touch(prof)
    _export(prof)
    return prof


def _personal_menu():
    last = _load_last()
    while True:
        print()
        print(text(LANG, "personal_header"))
        print("-" * 40)
        for n in range(1, 7):
            print(f"  {n}) {text(LANG, f'personal_{n}')}")
        print(f"  0) {text(LANG, 'personal_0')}")
        try:
            choice = input(text(LANG, "choose")).strip()
        except (KeyboardInterrupt, EOFError):
            print()
            return
        if choice == "0":
            return
        try:
            if choice == "1":
                _start_run()
                last = run_groups(tiers.QUICK_GROUPS, quick=True, tier="quick")
                _export(last)
                _show(last)
                _show_ranking(last)
            elif choice == "2":
                _start_run()
                last = run_groups(ORDER, tier="full")
                _export(last)
                _show(last)
                _show_ranking(last)
            elif choice == "3":
                prof = _my_protocols_check()
                if prof is not None:
                    last = prof
            elif choice == "4":
                last = _gaming_check()
            elif choice == "5":
                prof = _manual_scan()
                if prof is not None:
                    last = prof
                    _export(last)
                    _show(last)
            elif choice == "6":
                _show_ranking()
            else:
                print(text(LANG, "invalid_choice"))
            _pause()
        except _Back:
            continue
        except (KeyboardInterrupt, EOFError):
            print()
            continue


def _settings_menu():
    while True:
        try:
            _at_choice = True
            print()
            print(text(LANG, "settings_header"))
            print("-" * 40)
            saved = config.load_config(STATE_DIR).get("server_url")
            if saved:
                print(text(LANG, "my_server_current", url=saved))
            else:
                print(text(LANG, "my_server_default"))
            folder = config.log_dir(STATE_DIR)
            if folder:
                print(text(LANG, "log_dir_current", path=folder))
            else:
                print(text(LANG, "log_dir_default", path=STATE_DIR))
            mode = config.file_mode(STATE_DIR)
            print(text(LANG, "file_mode_current",
                       mode=text(LANG, f"file_mode_{mode}")))
            print(text(LANG, "my_server_state",
                       state="on" if config.server_enabled(STATE_DIR) else "off"))
            for n in range(1, 6):
                print(f"  {n}) {text(LANG, f'settings_{n}')}")
            print(f"  0) {text(LANG, 'settings_0')}")
            choice = input(text(LANG, "choose")).strip()
            _at_choice = False
            if choice == "0":
                return
            if choice == "1":
                raw = _ask(text(LANG, "my_server_prompt"), cancel_empty=False)
                if not raw:
                    config.clear_server_url(STATE_DIR)
                    print(text(LANG, "my_server_cleared"))
                else:
                    ok, detail = config.set_server_url(raw, STATE_DIR)
                    if ok:
                        print(text(LANG, "my_server_saved"))
                    elif detail == "invalid":
                        print(text(LANG, "my_server_invalid"))
                    else:
                        print(text(LANG, "my_server_unreachable", detail=detail))
            elif choice == "2":
                now = config.set_server_enabled(
                    not config.server_enabled(STATE_DIR), STATE_DIR)
                print(text(LANG, "my_server_now_on" if now else "my_server_now_off"))
            elif choice == "3":
                print(text(LANG, "log_dir_example", path=config.log_dir_example()))
                raw = _ask(text(LANG, "log_dir_prompt"), cancel_empty=False)
                ok, detail = config.set_log_dir(raw, STATE_DIR)
                if ok and detail == "cleared":
                    print(text(LANG, "log_dir_cleared", path=STATE_DIR))
                elif ok:
                    print(text(LANG, "log_dir_saved", path=detail))
                else:
                    print(text(LANG, "log_dir_invalid", detail=detail))
            elif choice == "4":
                print(text(LANG, "file_mode_explain"))
                raw = _ask(text(LANG, "file_mode_prompt"))
                mode = {"1": "replace", "2": "timestamped"}.get(raw)
                if mode and config.set_file_mode(mode, STATE_DIR):
                    print(text(LANG, "file_mode_saved",
                               mode=text(LANG, f"file_mode_{mode}")))
                else:
                    print(text(LANG, "invalid_choice"))
            elif choice == "5":
                print()
                print(text(LANG, "server_guide"))
            else:
                print(text(LANG, "invalid_choice"))
            _pause()
        except _Back:
            continue
        except (KeyboardInterrupt, EOFError):
            print()
            if _at_choice:
                return
            continue



def menu():
    while True:
        try:
            _at_choice = True
            print()
            print(text(LANG, "app_title"))
            if not is_admin():
                print(text(LANG, "admin_tip"))
            print(text(LANG, "main_menu_header"))
            print("-" * 40)
            for n in range(1, 4):
                print(f"  {n}) {text(LANG, f'main_{n}')}")
            print(f"  0) {text(LANG, 'menu_0')}")
            choice = input(text(LANG, "choose")).strip()
            _at_choice = False
            if choice == "0":
                print(text(LANG, "bye"))
                return 0
            if choice == "1":
                _personal_menu()
            elif choice == "2":
                _server_check()
                _pause()
            elif choice == "3":
                _settings_menu()
            else:
                print(text(LANG, "invalid_choice"))
                _pause()
        except _Back:
            continue
        except (KeyboardInterrupt, EOFError):
            print()
            if _at_choice:
                print(text(LANG, "bye")); return 0
            continue


def _dispatch(argv=None):
    parser = argparse.ArgumentParser(prog="fwcheck", description="Measure your own connection's firewall.")
    parser.add_argument("--quick", action="store_true", help="run the quick tier (ordinary user), no menu")
    parser.add_argument("--full", action="store_true", help="run all groups, no menu")
    parser.add_argument("--my-protocols", nargs="*", metavar="ENTRY",
                        help="deep test of your own endpoints: share links "
                             "or host:port+protocol (none = saved entries)")
    parser.add_argument("--gaming", action="store_true",
                        help="gaming check only: ready / risky / don't queue")
    parser.add_argument("--server", action="store_true",
                        help="server mode only: test this server's firewall")
    parser.add_argument("--json", metavar="PATH", help="write the profile JSON here")
    parser.add_argument("--log", metavar="PATH", help="also write the diagnostic log here (explicit opt-in; default: JSON result only)")
    parser.add_argument("--debug", action="store_true", help="verbose diagnostic log")
    parser.add_argument(
        "--server-url", metavar="URL",
        help="control-server base URL for the server group "
             "(default: saved My server; none built in)",
    )
    args = parser.parse_args(argv)

    if args.my_protocols is not None:
        os.makedirs(STATE_DIR, exist_ok=True)
        if args.my_protocols:
            entries, invalid = myprotocols.parse_entries(args.my_protocols)
            if invalid:
                print(text(LANG, "myproto_invalid",
                           items=", ".join(invalid)))
            if not entries:
                print(text(LANG, "myproto_none"))
                return 2
            config.set_my_protocols(
                [{k: e.get(k) for k in ("protocol", "host", "port",
                                        "sni", "transport", "name",
                                        "control_url")}
                 for e in entries], STATE_DIR)
            _my_protocols_check(entries=entries, log_path=args.log)
        else:
            # Reuse saved entries without prompting.
            saved = config.my_protocols(STATE_DIR)
            entries = []
            for e in saved:
                entry = (myprotocols.parse_entry(e["control_url"])
                         if e.get("control_url") else
                         myprotocols.parse_entry(
                             f"{e.get('host')}:{e.get('port')}"
                             f"+{e.get('protocol')}"))
                if entry:
                    entry["sni"] = e.get("sni") or entry.get("sni")
                    entry["name"] = e.get("name")
                    if e.get("sni"):
                        entry["tls_expected"] = True
                    entries.append(entry)
            if not entries:
                print(text(LANG, "myproto_none"))
                return 2
            _my_protocols_check(entries=entries, log_path=args.log)
        if args.log:
            print(text(LANG, "saved_log", path=args.log))
        return 0
    if args.gaming:
        os.makedirs(STATE_DIR, exist_ok=True)
        _gaming_check(log_path=args.log)
        if args.log:
            print(text(LANG, "saved_log", path=args.log))
        return 0
    if args.server:
        os.makedirs(STATE_DIR, exist_ok=True)
        _server_check(log_path=args.log)
        if args.log:
            print(text(LANG, "saved_log", path=args.log))
        return 0
    if args.quick or args.full:
        _start_run()
        log_path = args.log
        if args.quick:
            prof = run_groups(tiers.QUICK_GROUPS, log_path=log_path, debug=args.debug,
                              server_url=args.server_url, quick=True, tier="quick")
        else:
            prof = run_groups(ORDER, log_path=log_path, debug=args.debug,
                              server_url=args.server_url, tier="full")
        _show(prof)
        _show_ranking(prof)
        os.makedirs(STATE_DIR, exist_ok=True)
        if args.json:
            profile_mod.save(prof, args.json)
            profile_mod.save_history(prof, STATE_DIR)
            print(text(LANG, "saved_profile", path=args.json))
        else:
            _export(prof)
        if log_path:
            print(text(LANG, "saved_log", path=log_path))
        return 0
    return menu()


def main(argv=None):
    """Top level: Ctrl+C / EOF never shows a traceback (v0.9.2).
    Mid-form interrupts are caught by the menu loops and return to
    the menu; anything reaching here exits with a friendly Bye."""
    try:
        return _dispatch(argv)
    except (KeyboardInterrupt, EOFError):
        print()
        print(text(LANG, "bye"))
        return 0

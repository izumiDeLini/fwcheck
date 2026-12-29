"""Watch mode: repeat the quick scan every N minutes until Ctrl+C.

    fwcheck.py --watch 15

Each run is saved as its own timestamped result file (in the log
folder from Settings when one is set) and only what changed since the
previous run is printed, using the same diff as --compare. Ctrl+C
during a scan or during the wait stops cleanly: the interrupted scan
is discarded, every finished run is already on disk.

The loop is separate from the scan itself (run_once / save / sleep
are passed in) so it can be tested without a network.
"""

import time

from . import compare

MIN_INTERVAL_MINUTES = 1.0


def watch_loop(run_once, save, interval_s, sleep=None, clock=None,
               out=print, stamp=None, show_first=None, max_runs=None):
    """Run, save, diff against the previous run, wait; repeat.

    run_once() -> profile dict; save(profile) -> path it was saved to.
    show_first(profile) prints the first run in full (the baseline).
    The wait is measured from the start of a run, so runs start every
    interval_s seconds unless a scan takes longer than that, in which
    case the next one starts right away. Returns the number of
    finished runs."""
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    stamp = stamp or (lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    previous = None
    runs = 0
    try:
        while True:
            started = clock()
            prof = run_once()
            path = save(prof)
            runs += 1
            if previous is None:
                if show_first:
                    show_first(prof)
                out(f"[watch {stamp()}] run {runs} saved to {path} (baseline)")
            else:
                diff = compare.diff_profiles(previous, prof)
                out(f"[watch {stamp()}] run {runs} saved to {path}")
                if compare.has_changes(diff):
                    out(compare.render_diff(diff, header=False))
                else:
                    out("  no changes since the previous run")
            previous = prof
            if max_runs is not None and runs >= max_runs:
                break
            wait = max(0.0, interval_s - (clock() - started))
            minutes = wait / 60
            out(f"  next run in {minutes:.1f} min — Ctrl+C to stop")
            sleep(wait)
    except KeyboardInterrupt:
        out("")
        out(f"Watch stopped after {runs} finished run(s).")
    return runs

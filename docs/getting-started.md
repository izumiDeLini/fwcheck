# Getting started

## Requirements

- Python 3.9+ (standard library only — nothing to install)
- A terminal. Administrator/root unlocks the advanced test tier;
  without it, basic tests still run and skipped tests are reported.
  Tip: for the most complete test, run as admin — the raw-packet tests
  will be included; standard tests still run fully.

## Run

**Termux (Android)** — no root needed:

```bash
pkg install git python
git clone https://github.com/izumiDeLini/fwcheck.git
cd fwcheck
python fwcheck.py
```

**Linux / macOS:**

```bash
git clone https://github.com/izumiDeLini/fwcheck.git
cd fwcheck
python3 fwcheck.py
```

**Windows (CMD or PowerShell):**

```bat
git clone https://github.com/izumiDeLini/fwcheck.git
cd fwcheck
python fwcheck.py
```

**Without git:** download `fwcheck.pyz` (one file, the whole tool) or
the source zip from the
[Releases page](https://github.com/izumiDeLini/fwcheck/releases),
check it against `SHA256SUMS` (see the README), then run
`python3 fwcheck.pyz` — same menu and flags as `fwcheck.py`.

If `python` is not recognised on Windows, use `py fwcheck.py` instead.
On Linux/macOS `sudo python3 fwcheck.py`, and on Windows a terminal
opened as Administrator, unlocks the advanced raw-packet tests.

## The menu

```
fwcheck
  1. Personal — scans for yourself
  2. Server — test this server's firewall
  3. Settings
  0. Exit
```


Changed your mind inside a form? Press empty Enter or `0` at any
form prompt to go back — nothing is saved. (Where empty already
means clear/default, `0` is the way back.) Ctrl+C also just goes
back a step; at the main menu it exits cleanly.

Personal:

| # | Option | Meaning |
|---|---|---|
| 1 | Quick scan | Ordinary user, about 1 minute: social, AI tools, everyday sites; short DNS/TLS checks; small download; plain-language summary |
| 2 | Deep scan | Professional: every group, full matrices, control server |
| 3 | My protocols | Deep test of your own endpoints: paste config share links (links only); per protocol — reachability, TLS/SNI staged death point, ≥12 MB sustained upload (real HTTP for a control server, labelled sustained-send otherwise), expert log with caps. Credentials never stored |
| 4 | Gaming check | Ready to play? Decisive pre-match verdict (READY / RISKY / DON'T QUEUE) from loss, jitter, p95 and stalls — see docs/gaming.md |
| 5 | Manual test | Your own targets (domains, optional `:port`); staged DNS → TCP → TLS → HTTP per target |
| 6 | Last results | Connection methods ranked best to worst, with 0–100 scores from real measurements |
| 0 | Back | |

Each run saves exactly one result file: the JSON profile (in the
Settings log folder, replaced or timestamped per Settings). No
separate diagnostic log file is created from the menu.

Settings:

| # | Option | Meaning |
|---|---|---|
| 1 | My server | Enter your server URL once (validated with a live `/health` check, then saved to `~/.fwcheck/config.json`); it joins every scan. Empty input clears it — scans then cover your own internet only |
| 2 | My server on/off | Turn the saved server off to scan only your own internet (explicit `--server-url` still overrides) |
| 3 | Log folder | Where result files go from now on (example shown for your platform, e.g. `~/storage/shared/test` on Termux); the folder is created and checked writable before saving. Empty input returns to the default `~/.fwcheck` |
| 4 | Result files | Replace the previous result files, or keep each run beside the previous ones named by date/time (`fwcheck-YYYYMMDD-HHMMSS.json`). The last-profile pointer always updates, so Last results keeps working |
| 5 | Guide | How to set up my server: why it must answer, what it needs |
| 0 | Back | |

Server mode (run on the server itself): egress, DNS cleanliness,
listening ports, bindable VPN ports, IPv4/IPv6, stability — with a
plain "this server can serve" verdict. Bindable is not reachable
from the internet; that stays labelled unmeasured. See
docs/server-mode.md.


## Flag mode (no menu)

```bash
python3 fwcheck.py --quick                 # quick tier (ordinary user)
python3 fwcheck.py --full                  # all groups (deep scan)
python3 fwcheck.py --quick --json p.json   # profile to a chosen path
python3 fwcheck.py --quick --log run.log   # also write diagnostic log (explicit opt-in)
python3 fwcheck.py --quick --debug         # verbose log lines
python3 fwcheck.py --quick --log run.log --redact
                                           # mask IPs, UUIDs, link credentials in the log
python3 fwcheck.py --full --server-url https://my-server.example:8443
                                           # control-server base URL for the server group
```

`--server-url` overrides the saved My server for that run.

Working with saved results (no scan):

```bash
python3 fwcheck.py --compare old.json new.json   # what changed between two runs
python3 fwcheck.py --suggest last.json           # top methods, core, measured settings
```

- `--compare` prints the mode and sub-score changes, the methods that
  started or stopped working, every method whose status or score
  moved, and changes to the core, My protocols, Gaming and Server
  verdicts. Profiles saved before the per-method log get their
  statuses recomputed from their own measurements (the output says
  so). Exit code 0; 2 when a file is missing or unreadable.
- `--suggest` prints `key = value  # why` lines: the top three ranked
  methods, the recommended core, the recipe engine's picks with their
  measured parameters (e.g. `camouflage_sni_candidates`, the allowed
  names that completed TLS in that run) and the advisories. No server
  address, port, key or password is printed.

Watching a connection over time:

```bash
python3 fwcheck.py --watch 15                    # quick scan every 15 minutes
```

`--watch MINUTES` (at least 1) runs the quick scan, waits, and repeats
until Ctrl+C. The interval counts from the start of each run. Every
run is saved as its own `fwcheck-YYYYMMDD-HHMMSS.json` in the Settings
log folder (default `~/.fwcheck`), whatever the Result files setting
says, and the last-profile pointer updates each time. The first run
prints the normal report; later runs print only what changed since
the previous run (the `--compare` diff). Ctrl+C during a scan discards
that scan; finished runs are already saved. It cannot be combined
with `--full`, `--json`, `--gaming`, `--server` or `--my-protocols`.

## Output files

- **Profile JSON** — default `~/.fwcheck/last-profile.json`
  (schema: [profile-format.md](profile-format.md)). Every scan also
  writes a timestamped copy under `~/.fwcheck/history/`.
- **Diagnostic log** — only when a script explicitly passes `--log PATH`
  (menu runs never create one; the JSON result is enough). It can
  contain network details: it is yours, review before sharing.
- **My protocols results** — `~/.fwcheck/my-protocols.json`, written by
  each My protocols run and not replaced by later scans.
- **Config** — `~/.fwcheck/config.json` (My server URL, log folder,
  file mode and saved My protocols entries without credentials, when set).

During a scan a progress bar fills group by group with a check mark and
elapsed time per group; when output is piped or logged it falls back to
plain lines with no escape codes. Speed numbers everywhere are a short
capped test — labelled as such, not your full bandwidth.

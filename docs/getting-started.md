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
| 3 | My protocols | Deep test of your own endpoints: paste share links or `host:port+protocol`; per protocol — reachability, TLS/SNI staged death point, ≥12 MB sustained upload (real HTTP for a control server, labelled sustained-send otherwise), expert log with caps. Credentials never stored |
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
python3 fwcheck.py --full --server-url https://my-server.example:8443
                                           # control-server base URL for the server group
```

`--server-url` overrides the saved My server for that run.

## Output files

- **Profile JSON** — default `~/.fwcheck/last-profile.json`
  (schema: [profile-format.md](profile-format.md)). Every scan also
  writes a timestamped copy under `~/.fwcheck/history/`.
- **Diagnostic log** — only when a script explicitly passes `--log PATH`
  (menu runs never create one; the JSON result is enough). It can
  contain network details: it is yours, review before sharing.
- **Config** — `~/.fwcheck/config.json` (My server URL, log folder and
  file mode, when set).

During a scan a progress bar fills group by group with a check mark and
elapsed time per group; when output is piped or logged it falls back to
plain lines with no escape codes. Speed numbers everywhere are a short
capped test — labelled as such, not your full bandwidth.

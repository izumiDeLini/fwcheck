# Examples

Sample outputs from a real run of `fwcheck.py --full` (v0.3.0, all four groups).

- `sample-profile.json` — the JSON profile (schema v1) the run produced.
- `sample-run.log` — diagnostic log of the same run (today only
  written when a script explicitly passes `--log`).

Note: these were captured on a sandboxed development machine whose
outbound network passes through a proxy (plain DNS is blocked and raw
TLS to arbitrary IPs is intercepted) — which is why most probes fail
here while DoH succeeds. The tool records failed probes as results;
the mechanics are the point of the sample, not the verdicts. Run it on
a real connection to get real verdicts.

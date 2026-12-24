# Profile format (schema v1)

The profile is the machine-readable result of a scan — the input to
automatic per-user config generation, and the artefact a user may choose
to share with a service operator or a researcher.

```json
{
  "schema": 1,
  "tool": {"name": "fwcheck", "version": "0.1.0"},
  "created_at": "2026-12-06T20:15:00+01:00",
  "environment": {"os": "Linux", "os_release": "...", "python": "3.12.x", "admin": true},
  "mode": "normal-filtered",
  "tier": "full",
  "scores": {
    "dns_health": 55,
    "tls_freedom": null,
    "udp_liveness": null,
    "real_throughput": null,
    "bypass_capability": null
  },
  "results": { "dns": { "…": "raw per-test results, as measured" },
    "server": { "reachable": true, "health_ok": true, "page_status": 200,
      "download": { "…": "staged download; stalled transfers carry stalled_after_bytes, stalled_stage, time_to_first_byte_s" },
      "upload": { "…": "staged upload; same stall fields, per send/response stage" },
      "tls": { "tls_version": "TLSv1.3", "cipher": "…" }, "error": null } },
  "recipes": { "recommendations": ["…"], "advisories": ["…"] },
  "core": { "core": "xray", "line": "Best core for you: Xray",
            "reason": "…", "based_on": ["vless-reality-grpc"] },
  "gaming": { "…": "present after a gaming check" },
  "updated_at": "…present when a later check merged into this profile"
}
```

## Rules

- **No identity.** No public IP, no user hostname, no account data —
  by schema, not by promise.
- **`null` means untested.** Consumers must not treat a missing
  sub-score as zero.
- **Raw results are evidence.** `results` keeps the measured values
  (answers, RTTs, error kinds) so any verdict can be re-derived.
- **History is kept.** Each scan also writes a timestamped copy under
  `~/.fwcheck/history/`, so profiles from different moments and
  networks can be compared instead of overwritten.
- **Versioned.** `schema` increments on breaking changes; consumers
  should refuse unknown major schemas rather than guess.
- **`core` names the best core** (Xray / sing-box / either / app),
  derived from the top-ranked methods; the recommended core can
  always run the best method.
- **Merges refresh the stamp.** When a later check (gaming) merges
  into an existing profile, `tool.version` is refreshed and
  `updated_at` added; `created_at` stays the original scan time.
  Each merged section (`gaming`, `my_protocols`, `server_mode`)
  also carries its own `tested_at`, the moment that check ran.
- **`tier` names the depth** that produced the profile: `"quick"`,
  `"full"` or `"manual"`. A quick or manual profile is partial by
  design — groups that did not run stay `null`, and the web results of
  a manual run cover only the targets the user typed.

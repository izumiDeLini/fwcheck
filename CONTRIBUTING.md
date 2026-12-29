# Contributing to fwcheck

Welcome — this project exists so that anyone facing a filtered network
can understand it, and so that the knowledge compounds in public.

## Ground rules

- **Standard library only.** fwcheck must run anywhere Python 3 runs,
  with zero installation. PRs that add a runtime dependency will not be
  merged.
- **A test must never crash the scan.** A failed probe is a result.
  Catch broadly inside your module; the engine also guards you.
- **Document every probe.** If your test sends it, `docs/tests-reference.md`
  describes it: what is sent, to whom, what the answers mean.
- **No identity, ever.** Nothing that identifies a user goes into the
  profile, the log defaults, or an issue template.
- **English is the base language.** UI strings go through `fwcheck/i18n/`
  — add the English key and, if you can, the Persian one.

## Adding a test

1. Create `fwcheck/tests/<your_group>.py` (or extend a group) exposing
   `GROUP = {"id": ..., "title": ...}` and `run(ctx) -> dict`.
2. Register it in `fwcheck/tests/__init__.py`.
3. Return JSON-serialisable results only; log generously via `ctx.log`.
4. Add unit tests under `tests/` for any pure logic (parsers, scoring).
5. Update `docs/tests-reference.md` and `CHANGELOG.md`.

## Style

- Python 3, formatted with default `black`-compatible style, docstrings
  that explain *why*, not *what*.
- Keep modules small. The engine core must stay UI-independent: the same
  core will power a future graphical app.

## Translations

Persian (`fa`) is the second language. To add another: copy
`fwcheck/i18n/en.json`, translate the values, and note in your PR if the
translation is machine-assisted — honesty about that is a feature here.

# Security policy

## What fwcheck is — and is not

fwcheck is a **measurement** tool. It sends small, documented probes and
records the answers. It does not tunnel your traffic, does not install
anything, does not change system settings, and does not persist beyond
the files it tells you about (profile JSON, optional diagnostic log,
`~/.fwcheck/` state).

Every probe is listed in [docs/tests-reference.md](docs/tests-reference.md)
with exactly what it sends. If a probe is not documented there, it is a
bug — please report it.

## Your data

- No telemetry. No analytics. No phone-home of any kind.
- The JSON profile contains no public IP of yours, no hostname of your
  device, no account data. My protocols results keep the host, port and
  SNI of the servers you entered (never UUIDs, passwords or keys).
- The diagnostic log *can* contain network details (resolver addresses,
  timings). It is created only when you ask for it, and it is yours:
  review it before sharing, and prefer sharing it with the addresses you
  trust. Add `--redact` to mask addresses and link credentials
  before sharing a log publicly.

## Reporting a vulnerability

Open a GitHub issue with the label `security`, or contact the
maintainers privately if the issue is sensitive. Please do not disclose
a vulnerability publicly before a fix is available.

## A note on test domains

The canary domain list is small, public and low-sensitivity by design
(see docs/tests-reference.md). Running measurement probes may be
restricted in some jurisdictions; you are responsible for your own use.

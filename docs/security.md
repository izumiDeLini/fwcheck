# Security model

See also the project [SECURITY.md](../SECURITY.md).

## What fwcheck does with privileges

Basic tests need no privileges. The advanced tier (raw-packet probes:
fake-SNI injection, TTL/fragment experiments) needs root/Administrator —
the same reason classic measurement tools do. fwcheck detects its
privilege level, says plainly which tests it skipped, and never asks
for a password itself: you elevate the terminal, not the tool.

## Data handling

- Profiles are identity-free **by schema**.
- Logs are opt-in and may contain network details; treat them like a
  packet capture of your own traffic: review before sharing.
- Nothing is uploaded anywhere. There is no server component required
  for the basic battery; control endpoints used by later phases will be
  documented, few, and replaceable in configuration.

## Threat model (honest)

- A censor can see that measurement probes happened; the basic battery
  is designed to look like ordinary application traffic (standard DNS
  queries, ordinary TLS handshakes), and the domain list is small and
  low-sensitivity. The advanced tier is labelled as such and is opt-in.
- Published measurement research on the target networks has found no
  persistent punishment following SNI-based resets; fwcheck nevertheless
  treats consent and user control (stop anytime, volume caps) as hard
  requirements.

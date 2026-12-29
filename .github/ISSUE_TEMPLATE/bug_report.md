---
name: Bug report
about: Something fwcheck did wrong
labels: bug
---

**What happened**

**What you expected**

**Environment**
- OS and version:
- Python version:
- fwcheck version (`python3 fwcheck.py --version`):
- Network type (home / mobile data / university / other):
- Ran as administrator/root? (yes/no)

**Diagnostic log**
If you can, attach a log from a run like
`python3 fwcheck.py --quick --log run.log --redact`.
`--redact` masks addresses and link credentials; review the log
anyway before posting.

**Profile JSON** (optional). It holds no IP of yours and no credentials,
but My protocols results keep your servers' host, port and SNI: remove
that section if you don't want to share it.

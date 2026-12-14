# Server mode

Roadmap phase 4 (v0.8.4). Run fwcheck **on the server itself** and
choose **2) Server — test this server's firewall** in the main menu
(or `python fwcheck.py --server`). No root is required for the
standard checks.

## What it checks

- **Outbound egress** — TCP connect to 1.1.1.1:443/80/53, failures
  kept, not hidden.
- **DNS cleanliness** — canary domains via 1.1.1.1 (poisoned answers
  flagged), plus DoH and DoT reachability.
- **Listening ports inventory** — TCP/UDP ports listening locally,
  parsed from `/proc/net/{tcp,tcp6,udp,udp6}`. Ports only; process
  names need root and are not shown.
- **Bind test** — can this box bind common VPN ports (TCP
  443/8443/30130/30131/30132, UDP 443/8443/30132/30133)?
  `free` / `in_use` / `denied` per port.
- **IPv4/IPv6 presence** — the source address the OS would use per
  family (a route exists; not proof the address is public).
- **Network hints** — default-route interface, resolv.conf
  nameservers, clock plausibility (certificates and REALITY care
  about a sane clock).
- **Stability + throughput sanity** — the same packet-loss/jitter
  probe and a small download/upload as the personal scans.

## Verdict

Plain lines: whether this server can serve REALITY/TCP protocols
(egress plus the exact measured bind states: ports free to bind,
already serving/in use, or denied — privileged ports need root to
test/bind), UDP protocols (Hysteria2/TUIC/WireGuard), and
whether DNS is clean.

## Honesty limit

**Bindable is not reachable.** Binding a port locally proves it is
free on this box; a cloud firewall or provider filter can still
drop it before it reaches the internet, let alone a filtered
country. True inbound reachability needs an external probe from
another network, so server mode labels it **not measured** instead
of claiming it. Test from outside before trusting a port.

The result is saved into the profile JSON as the `server_mode`
section, and Last results shows the last server verdict line.

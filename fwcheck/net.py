"""Direct HTTP access for measurements.

fwcheck measures *your* connection. If urllib picked up HTTP(S)_PROXY
from the environment, every HTTP probe (DoH, speed, control server)
would silently go through that proxy and the verdict would describe
the proxy, not the connection. All measurement requests therefore use
an opener with proxies disabled.
"""

import urllib.request

_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def urlopen(req, timeout):
    """urllib.request.urlopen, but never through an environment proxy."""
    return _DIRECT_OPENER.open(req, timeout=timeout)


def env_proxy_present():
    """True when the environment defines an HTTP(S) proxy (logged as a hint)."""
    proxies = urllib.request.getproxies()
    return bool(proxies.get("http") or proxies.get("https"))

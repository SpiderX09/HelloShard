"""Whether this computer has a way out, for IPv4 and IPv6 apart."""
from __future__ import annotations

import contextlib
import errno
import socket
import time

from helloshard import dns_state

# Reachability of each address family, probed via a connected UDP socket.
# connect() on a datagram socket sends no packets — it only asks the kernel to
# pick a route and a source address — so the probe is free and silent. On an
# IPv4-only host this lets the resolver skip the IPv6 DoH/DNS endpoints
# instead of collecting a WSAENETUNREACH from each of them on every pass.
# Cached and re-probed on a coarse timer so a host that gains or loses a
# family is noticed without paying the syscall on every lookup.
_FAMILY_PROBE_ADDR = {
    socket.AF_INET:  "1.1.1.1",
    socket.AF_INET6: "2606:4700:4700::1111",
}
_FAMILY_RECHECK = 30.0  # seconds between route re-probes


def _has_route(family):
    try:
        with contextlib.closing(socket.socket(family, socket.SOCK_DGRAM)) as probe:
            probe.connect((_FAMILY_PROBE_ADDR[family], 53))
            src = probe.getsockname()[0]
    except OSError:
        return False
    # A link-local or loopback source address means an interface exists but
    # there is no usable global route.
    return not (src.startswith("fe80") or src in ("::", "::1", "0.0.0.0", "127.0.0.1"))


def offline():
    """Whether this computer has no way out at all right now, as just before
    and after sleep. Asks the kernel each time: a remembered answer could be
    from before the network went away."""
    return not (_has_route(socket.AF_INET) or _has_route(socket.AF_INET6))


def family_usable(family):
    """True if the host currently has a usable route for this address family."""
    now = time.monotonic()
    with dns_state.lock:
        network = dns_state.network
        cached = dns_state.family_state.get(family)
        if cached is not None and now < cached[1]:
            return cached[0]
    usable = _has_route(family)
    with dns_state.lock:
        if network != dns_state.network:
            return usable
        dns_state.family_state[family] = (usable, now + _FAMILY_RECHECK)
    return usable


def is_stranded(address):
    """True if this computer lost `address`, one of its own, and has another
    way out by now. During a short outage the same address may still return."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    if _is_local_address(family, address):
        return False
    return family_usable(socket.AF_INET) or family_usable(socket.AF_INET6)


def _is_local_address(family, address):
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind((address, 0))
    except OSError as exc:
        return exc.errno != errno.EADDRNOTAVAIL
    return True


def skip_unroutable(server_ip):
    """True if this resolver's address family has no route while the other one
    does — skipping it avoids a guaranteed network-unreachable error. When
    NEITHER family probes usable the filter disengages (fail open), so the
    resolver still tries everything rather than nothing."""
    if ":" in server_ip:
        fam, other = socket.AF_INET6, socket.AF_INET
    else:
        fam, other = socket.AF_INET, socket.AF_INET6
    return not family_usable(fam) and family_usable(other)

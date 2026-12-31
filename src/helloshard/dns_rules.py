"""Which names are never asked for, and which answers are refused."""
from __future__ import annotations

import ipaddress
import os
import socket

from helloshard import networks, problems


def is_ip(h):
    """True if h is a literal IPv4 or IPv6 address (so no DNS is needed)."""
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, h)
            return True
        except (OSError, ValueError):
            pass
    return False


# ── Local names ───────────────────────────────────────────────────────────────
# Names that only this machine or network knows. Public DNS answers NXDOMAIN
# for them, which would make routers, NAS boxes and dev hosts unreachable.
_LOCAL_SUFFIXES = (".localhost", ".local", ".lan", ".home", ".internal",
                   ".intranet", ".localdomain", ".home.arpa")
_HOSTS_FILE = "/etc/hosts"
_hosts_cache: tuple = (None, {})


def hosts_names():
    """{name: ip} from /etc/hosts (IPv4 preferred), re-read when it changes."""
    global _hosts_cache
    try:
        stat = os.stat(_HOSTS_FILE)
        stamp = (stat.st_mtime_ns, stat.st_size)
        if _hosts_cache[0] == stamp:
            return _hosts_cache[1]
        names = {}
        with open(_HOSTS_FILE, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                fields = line.split("#", 1)[0].split()
                if not fields or not is_ip(fields[0]):
                    continue
                for name in fields[1:]:
                    name = name.lower()
                    if name not in names or (":" in names[name]
                                             and ":" not in fields[0]):
                        names[name] = fields[0]
    except OSError:
        return {}
    _hosts_cache = (stamp, names)
    return names


def check_name(hostname):
    """Refuse what cannot be a DNS name. Asking for it would fail at every
    server, which must not count as secure DNS being blocked."""
    name = hostname.removesuffix(".")
    if (not name.isascii() or len(name) > 253
            or any(not 1 <= len(label) <= 63 for label in name.split("."))):
        raise problems.mark(socket.gaierror(
            getattr(socket, "EAI_NONAME", -2),
            f"{hostname} is not a valid site name"), problems.BAD_NAME)


def is_local_name(hostname):
    name = hostname.rstrip(".").lower()
    return "." not in name or name.endswith(_LOCAL_SUFFIXES)


# ── Answers that are refused ─────────────────────────────────────────────────
class BlockedByDNS(socket.gaierror):
    """The DNS service answered 0.0.0.0 or ::, its way of blocking a name."""
    problem = problems.BLOCKED


def refuse_blocked(hostname, ip):
    # Connecting there would reach this computer: Linux takes the unspecified
    # address for itself, so a blocked site would open whatever runs here.
    if ip in ("0.0.0.0", "::"):
        raise BlockedByDNS(getattr(socket, "EAI_NONAME", -2),
                           f"{hostname} is blocked by the DNS service")


class PrivateAddress(socket.gaierror):
    """A public name led to this computer or a device on its network."""
    problem = problems.PRIVATE


# This computer. Linux takes the unspecified addresses for itself as well.
_LOOPBACK = tuple(map(ipaddress.ip_network, (
    "127.0.0.0/8", "::1/128", "0.0.0.0/8", "::/128")))
_PRIVATE = _LOOPBACK + tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10",    # Tailscale, and providers that share one address
    "fc00::/7", "fe80::/10")))


# IPv6-only networks reach IPv4 addresses through these (NAT64).
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _is_this_computer(ip):
    """True if connecting to `ip` would reach this computer: only then does it
    pick that same address to call from. Connecting UDP sends nothing."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET,
                           socket.SOCK_DGRAM) as probe:
            probe.connect((ip, 9))
            return probe.getsockname()[0] == ip
    except OSError:
        return False


def public_only(hostname, ips, secure=True):
    """`ips` without those a public name has no business pointing at.

    Anyone can point a name of theirs at a device behind your router, and a
    web page under that name could then talk to it (DNS rebinding). Browsers
    guard against this by address, which they cannot see behind a proxy.
    The network's own DNS (not `secure`) may rightly name devices on the
    network, such as a sign-in page, but never this computer.
    """
    refused = _PRIVATE if secure else _LOOPBACK
    if secure and any(":" in ip for ip in ips):
        refused += networks.ipv6_neighbours()

    def is_public(ip):
        address = ipaddress.ip_address(ip.partition("%")[0])
        address = getattr(address, "ipv4_mapped", None) or address
        if address in _NAT64:
            address = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        return not (any(address in network for network in refused)
                    or _is_this_computer(str(address)))

    public = tuple(ip for ip in ips if is_public(ip))
    if ips and not public:
        raise PrivateAddress(getattr(socket, "EAI_NONAME", -2),
                             f"{hostname} points to a private address")
    return public

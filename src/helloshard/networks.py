"""Tell one network from another, without asking anyone."""
from __future__ import annotations

import errno
import ipaddress
import socket
import struct
import time
from pathlib import Path

_PROC = Path("/proc/net")
_NO_ADDRESS = "00:00:00:00:00:00"
_RECENT = 1.0           # seconds an answer may serve every new connection
_last = ("", float("-inf"))


def suspended_seconds():
    """Linux BOOTTIME counts suspend, MONOTONIC does not. Works in Flatpak."""
    return time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()


def current():
    """Something that stays the same on one network and differs on another: the
    router's hardware address, or the interface where there is none, as with
    mobile data and VPNs. "" when it cannot be told."""
    global _last
    name = _read()
    _last = (name, time.clock_gettime(time.CLOCK_BOOTTIME))
    return name


def recent():
    """current(), without reading the system's tables for every connection."""
    name, read_at = _last
    return name if time.clock_gettime(time.CLOCK_BOOTTIME) - read_at < _RECENT else current()


def link():
    """How this computer is attached: the interface, the router's address and
    its own. For when current() cannot name the router. Unlike that, it can
    change on one network, and "" means that there is no way out."""
    try:
        return _ipv4_link() or _ipv6_link()
    except (OSError, ValueError, IndexError):
        return ""


def links():
    """Like link(), but for IPv4 and IPv6 apart, without what is missing. After
    a wake one of them can be back before the other."""
    found = []
    for read in (_ipv4_link, _ipv6_link):
        try:
            found.append(read())
        except (OSError, ValueError, IndexError):
            pass
    return tuple(filter(None, found))


def _ipv4_link():
    default = _default_route()
    if default is None:
        return ""
    return f"{default[0]} {default[2]} {_own_address(socket.AF_INET, '1.1.1.1')}"


def _ipv6_link():
    default = min((r for r in _ipv6_routes() if r[1] == "00" and r[0] == "0" * 32),
                  key=lambda r: int(r[5], 16), default=None)
    if default is None:
        return ""
    # Only the network's half: the other changes for privacy.
    own = ipaddress.ip_address(_own_address(socket.AF_INET6, "2606:4700:4700::1111"))
    return f"{default[9]} {default[4]} {own.packed[:8].hex()}"


def same(one, other):
    """Whether two (current(), links()) pairs are of one network."""
    if one[0] and other[0] and (":" in one[0] or ":" in other[0]):
        return one[0] == other[0]               # a router is known, both have a name
    return not set(one[1]).isdisjoint(other[1])


def ipv6_neighbours():
    """The IPv6 networks this computer is directly on. Devices there have public
    addresses, yet the router's firewall does not stand between them and us."""
    try:
        return tuple(network for network, _interface in _ipv6_direct()
                     if network.prefixlen < 128)
    except (OSError, ValueError, IndexError):
        return ()


def left_behind(address, peer):
    """Whether what a connection from `address`, one of our own, sends to `peer`
    now leaves by a network that `address` does not belong to. No answer can
    come back then. Linux picks the way out by destination: with a cable plugged
    in, connections over a hotspot send into the cable, even though the hotspot
    is still there. Cable and Wi-Fi at one router are one network. In doubt, no."""
    if "%" in address:                  # link-local: tied to its interface
        return False
    try:
        interface, own = _way_out(address, peer), _interfaces(address)
    except (OSError, ValueError, IndexError, struct.error):
        return False
    return bool(interface and own) and interface not in own


def _way_out(address, peer):
    """The interface by which a packet from `address` to `peer` would leave now,
    or "" if it would stay on this computer. Asks the kernel, which also knows
    of rules that give an address routes of its own. Sends nothing."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    to, source = socket.inet_pton(family, peer), socket.inet_pton(family, address)
    bits = len(to) * 8
    # From linux/rtnetlink.h: struct rtmsg, then RTA_DST and RTA_SRC.
    question = struct.pack("=8BI", family, bits, bits, 0, 0, 0, 0, 0, 0)
    for kind, value in ((1, to), (2, source)):
        question += struct.pack("=HH", 4 + len(value), kind) + value
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as kernel:
        kernel.settimeout(1)
        # RTM_GETROUTE, NLM_F_REQUEST
        kernel.send(struct.pack("=IHHII", 16 + len(question), 26, 1, 1, 0) + question)
        answer = kernel.recv(8192)
    size, kind = struct.unpack_from("=IH", answer)
    if kind != 24:                      # not RTM_NEWROUTE: there is no way
        raise OSError(errno.ENETUNREACH, "no route")
    if answer[16 + 7] != 1:             # not RTN_UNICAST
        return ""
    at = 16 + 12
    while at < size:
        length, kind = struct.unpack_from("=HH", answer, at)
        if kind == 4:                   # RTA_OIF
            return socket.if_indextoname(*struct.unpack_from("=I", answer, at + 4))
        at += max(length + 3 & ~3, 4)
    raise OSError(errno.ENETUNREACH, "no interface")


def _interfaces(address):
    """The interfaces attached to the network that `address` is from. Empty if
    that network is not known, as with the single addresses of some VPNs."""
    if ":" in address:
        # Our own addresses are listed too, each with its interface.
        return {interface for network, interface in _ipv6_direct()
                if ipaddress.ip_address(address) in network}
    number, = struct.unpack("=I", socket.inet_aton(address))
    routes = [line.split() for line in
              (_PROC / "route").read_text(encoding="ascii").splitlines()[1:]]
    return {r[0] for r in routes if r[2] == "00000000" != r[7]
            and number & int(r[7], 16) == int(r[1], 16)}


def _ipv6_direct():
    """(network, interface) for each IPv6 network this computer is directly on,
    down to single addresses."""
    return [(ipaddress.IPv6Network((bytes.fromhex(r[0]), int(r[1], 16))), r[9])
            for r in _ipv6_routes() if r[4] == "0" * 32 and int(r[1], 16) >= 64]


def _own_address(family, towards):
    # Connecting UDP sends nothing: it only picks a route.
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        probe.connect((towards, 9))
        return probe.getsockname()[0]


def _ipv6_routes():
    """Usable routes: up (1), and not there to reject (0x200)."""
    routes = [line.split() for line in
              (_PROC / "ipv6_route").read_text(encoding="ascii").splitlines()]
    return [r for r in routes if r[9] != "lo" and int(r[8], 16) & 0x201 == 1]


def _default_route():
    routes = [line.split() for line in
              (_PROC / "route").read_text(encoding="ascii").splitlines()[1:]]
    return min((r for r in routes if r[1] == r[7] == "00000000"),
               key=lambda r: int(r[6]), default=None)


def _read():
    try:
        default = _default_route()
        if default is None:
            return ""
        interface = default[0]
        gateway = socket.inet_ntoa(struct.pack("=I", int(default[2], 16)))
        if gateway == "0.0.0.0":
            return interface
        for line in (_PROC / "arp").read_text(encoding="ascii").splitlines()[1:]:
            entry = line.split()
            if entry[0] == gateway and entry[5] == interface and entry[3] != _NO_ADDRESS:
                return entry[3]
    except (OSError, ValueError, IndexError, struct.error):
        pass
    return ""

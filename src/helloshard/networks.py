"""Tell one network from another, without asking anyone."""
from __future__ import annotations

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


def _read():
    try:
        routes = [line.split() for line in
                  (_PROC / "route").read_text(encoding="ascii").splitlines()[1:]]
        default = min((r for r in routes if r[1] == r[7] == "00000000"),
                      key=lambda r: int(r[6]), default=None)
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

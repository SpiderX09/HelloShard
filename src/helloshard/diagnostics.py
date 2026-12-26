"""A problem report that is safe to post in public.

It never contains a site name, an address, or the custom resolver's URL: only
versions, plain settings, and how often each kind of problem happened.
"""
from __future__ import annotations

import os
import platform
from pathlib import Path

from helloshard import __version__, in_flatpak, problems as kinds, shaping

def _distribution():
    # Inside the Flatpak, /etc/os-release describes the runtime, not the system.
    paths = ("/run/host/os-release",) if in_flatpak() else ("/etc/os-release",
                                                            "/usr/lib/os-release")
    for path in paths:
        try:
            with open(path, encoding="utf-8") as release:
                for line in release:
                    key, _sep, value = line.strip().partition("=")
                    if key == "PRETTY_NAME":
                        return value.strip('"\'')
        except OSError:
            continue
    return "unknown"


def _package():
    if in_flatpak():
        from helloshard.updates import from_flathub
        return "Flatpak from Flathub" if from_flathub() else "Flatpak"
    if str(Path(__file__)).startswith("/usr/lib/helloshard-linux/"):
        return "deb"
    return "source"


def _span(seconds):
    """A rough length of time: enough to compare, too rough to place."""
    minutes = int(seconds // 60)
    if minutes < 1:
        return "under a minute"
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours < 24 else f"{hours // 24} d {hours % 24} h"


def _resources():
    """Memory, threads and open files of HelloShard. Growth over days of use
    would mean a leak."""
    try:
        status = Path("/proc/self/status").read_text(encoding="ascii", errors="replace")
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        memory = int(fields["VmRSS"].split()[0]) // 1024
        return (f"{memory} MB memory, {int(fields['Threads'])} threads, "
                f"{len(os.listdir('/proc/self/fd'))} open files")
    except (OSError, ValueError, KeyError, IndexError):
        return "unknown"


def _health(health):
    running, changed = health["running"], health["changed"]
    changes = str(health["changes"])
    if changed is not None:
        changes += f", last {_span(changed)} ago"
    lookups = f"{health['answered']} answered, {health['failed']} failed"
    if health["failing"]:
        lookups += f", the last {health['failing']} in a row"
    return [
        f"Running for: {'not running' if running is None else _span(running)}",
        f"Secure DNS lookups: {lookups}",
        f"Network: {health['network']}",
        f"Network changes: {changes}",
        f"Wakes from sleep: {health['wakes']}",
        f"Connections ended by network changes: {health['ended']}",
        f"Resources: {_resources()}",
    ]


def report(settings, custom_resolver, running, total, problems, toolkit, remembered=0,
           *, matches=None, pending=False, active=0, signing_in=False, health=None):
    """`problems` maps each kind in problems.py to its count. `remembered` is how many sites
    Automatic keeps a method for: the count only, never the sites. `health` is
    what ProxyServer.health() gives."""
    def onoff(value):
        return "on" if value else "off"

    # Only fixed category labels may enter the clipboard, even if a caller
    # accidentally passes a raw log line as a problem key.
    counts = {}
    for kind, count in problems.items():
        label = kind if kind in kinds.ALL else kinds.OTHER
        counts[label] = counts.get(label, 0) + count
    method = settings["method"]
    route = "unknown" if matches is None else ("matches" if matches else "changed")
    lines = [
        f"HelloShard: {__version__} ({_package()})",
        f"System: {_distribution()}",
        f"Desktop: {os.environ.get('XDG_CURRENT_DESKTOP', 'unknown')}"
        f" ({os.environ.get('XDG_SESSION_TYPE', 'unknown')})",
        f"Python: {platform.python_version()}, {toolkit}",
        f"Proxy: {onoff(running)}, {total} connections, {active} active",
        f"GNOME HTTP/HTTPS proxy: {route if running else 'not checked'}",
        f"Pending restart: {'yes' if pending else 'no'}",
        f"Method: {shaping.METHODS[method][0]}, piece size {settings['fragment']}",
        f"Remembered sites: {remembered}",
        f"Default port: {'yes' if settings['port'] == 8881 else 'no'}",
        f"Secure DNS: {onoff(not settings['no_doh'])}"
        + (" (signing in to a network)" if signing_in else ""),
        f"Ordinary DNS as backup: {onoff(settings['dns_fallback'])}",
        f"Custom resolver: {'yes' if custom_resolver else 'no'}",
        *(_health(health) if health else ()),
        "Problems: " + (", ".join(f"{kind} ×{count}" for kind, count
                                  in sorted(counts.items())) or "none"),
    ]
    return "\n".join(lines)

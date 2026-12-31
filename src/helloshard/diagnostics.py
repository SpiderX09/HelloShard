"""A problem report that is safe to post in public.

It never contains a site name, an address, or the custom resolver's URL: only
versions, plain settings, and how often each kind of problem happened.
"""
from __future__ import annotations

import os
import platform
import time
from collections import Counter
from pathlib import Path

from helloshard import __version__, in_flatpak, problems as kinds, shaping
from helloshard.activity import LOG_MAX_ENTRIES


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


def _duration(seconds):
    return f"{seconds * 1000:.0f} ms" if seconds < 1 else f"{seconds:.1f} s"


def _measure():
    """(memory now, how much of it is in swap, most memory so far, threads, open
    files) of HelloShard, or None. Memory is in MB. Linux counts what it swapped
    out apart, and leaves it out of the most."""
    try:
        status = Path("/proc/self/status").read_text(encoding="ascii", errors="replace")
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        fields.setdefault("VmSwap", "0 kB")
        here, most, swapped = (int(fields[name].split()[0])
                               for name in ("VmRSS", "VmHWM", "VmSwap"))
        now = here + swapped
        return (now // 1024, swapped // 1024, max(now, most) // 1024, int(fields["Threads"]),
                len(os.listdir("/proc/self/fd")))
    except (OSError, ValueError, KeyError, IndexError):
        return None


class Usage:
    """What HelloShard uses, now and before. Growth over days of use would mean
    a leak, so a report also gives the peak and how it was soon after launch."""

    EARLY = 600             # seconds awake
    _EVERY = 1.0            # seconds between looks for a peak

    def __init__(self):
        self._began = self._looked = time.monotonic()
        self._most = self._threads = self._files = 0
        self._early = None

    def sample(self, connections=0):
        """Called several times a second. Shorter peaks can be missed.
        `connections` is how many are open."""
        now = time.monotonic()
        if now - self._looked >= self._EVERY:
            self._looked = now
            self._look(now, connections)

    def _look(self, now, connections=None):
        found = _measure()
        if found is not None:
            memory, swapped, most, threads, files = found
            self._most = max(self._most, most)
            self._threads = max(self._threads, threads)
            self._files = max(self._files, files)
            if (self._early is None and connections is not None
                    and now - self._began >= self.EARLY):
                self._early = connections, memory, threads, files, swapped
        return found

    def lines(self):
        found = self._look(time.monotonic())
        if found is None:
            return ["Resources: unknown"]
        memory, swapped, _most, threads, files = found
        lines = [f"Resources: {self._shown(memory, threads, files, swapped)}",
                 f"Resources at most: {self._shown(self._most, self._threads, self._files)}"]
        if self._early is not None:
            connections, *early = self._early
            lines.append(f"Resources {self.EARLY // 60} min after launch: "
                         f"{self._shown(*early)}, {connections} active connections")
        return lines

    @staticmethod
    def _shown(memory, threads, files, swapped=0):
        in_swap = f" ({swapped} MB of it in swap)" if swapped else ""
        return f"{memory} MB memory{in_swap}, {threads} threads, {files} open files"


def _health(health):
    running, changed = health["running"], health["changed"]
    changes = str(health["changes"])
    if changed is not None:
        changes += f", last {_span(changed)} ago"
    lookups = f"{health['answered']} answered, {health['failed']} failed"
    if health["failing"]:
        lookups += f", the last {health['failing']} in a row"
    if running is None:
        since = "not running"
    else:
        since = _span(running) + " awake"
        if health["asleep"] >= 60:
            since += f", {_span(health['asleep'])} asleep"
    times = health["times"]
    speed = "not measured"
    if times["typical"] is not None:
        speed = (f"typically {_duration(times['typical'])}, 19 of 20 within "
                 f"{_duration(times['most'])}, slowest {_duration(times['slowest'])}")
    count, last, slowest, waiting = times["recovery"]
    recovery = "not measured"
    if count:
        recovery = (f"{count} time{'s' * (count > 1)}, last {_duration(last)}, "
                    f"slowest {_duration(slowest)}")
    if waiting is not None:
        recovery = f"{recovery if count else 'never'}, waiting for {_duration(waiting)} now"
    return [
        f"Running for: {since}",
        f"Secure DNS lookups: {lookups}",
        f"Secure DNS answer time: {speed}",
        f"Secure DNS back after a wake or network change: {recovery}",
        f"Network: {health['network']}",
        f"Network changes: {changes}",
        f"Wakes from sleep: {health['wakes']}",
        f"Connections ended by network changes: {health['ended']}",
    ]


class Sites:
    """How many sites a kind of problem concerned, and how often the worst of
    them. Tells one broken server from a wider problem. Keeps only what Python's
    hash() gives, which differs at each launch, never a name."""

    MOST = 1000             # to remember

    def __init__(self):
        self._counts = Counter()
        self._more = False

    def add(self, site, count):
        key = hash(site.lower().rstrip("."))
        if key in self._counts or len(self._counts) < self.MOST:
            self._counts[key] += count
        else:
            self._more = True

    def __str__(self):
        if len(self._counts) == 1:
            return "1 site"
        if self._more:          # the worst may be one that was not remembered
            return f"over {len(self._counts)} sites"
        return f"{len(self._counts)} sites, one of them ×{max(self._counts.values(), default=0)}"


def report(settings, custom_resolver, running, total, problems, toolkit, remembered=0,
           *, matches=None, pending=False, active=0, signing_in=False, health=None,
           usage=None, ages=None, sites=None, activity_rows=0):
    """`problems` maps each kind in problems.py to its count. `remembered` is how many sites
    Automatic keeps a method for: the count only, never the sites. `health` is
    what ProxyServer.health() gives, `usage` a Usage. `ages` maps kinds of problem
    to the seconds since each last happened, and `sites` to their Sites.
    `activity_rows` counts retained rows before any search or filter."""
    def onoff(value):
        return "on" if value else "off"

    # Only fixed category labels may enter the clipboard, even if a caller
    # accidentally passes a raw log line as a problem key.
    counts, last = {}, {}
    for kind, count in problems.items():
        label = kind if kind in kinds.ALL else kinds.OTHER
        counts[label] = counts.get(label, 0) + count
        if ages and kind in ages:
            last[label] = min(last.get(label, ages[kind]), ages[kind])

    def seen(kind):
        details = [str(sites[kind])] if sites and kind in sites else []
        if kind in last:
            details.append(f"last {_span(last[kind])} ago")
        return f"{kind} ×{counts[kind]}" + (f" ({'; '.join(details)})" if details else "")

    method = settings["method"]
    route = "unknown" if matches is None else ("matches" if matches else "changed")
    lines = [
        f"HelloShard: {__version__} ({_package()})",
        f"System: {_distribution()}",
        f"Desktop: {os.environ.get('XDG_CURRENT_DESKTOP', 'unknown')}"
        f" ({os.environ.get('XDG_SESSION_TYPE', 'unknown')})",
        f"Python: {platform.python_version()}, {toolkit}",
        f"Proxy: {onoff(running)}, {total} connections, {active} active"
        + (f", {health['most']} at most" if health else ""),
        f"GNOME HTTP/HTTPS proxy: {route if running else 'not checked'}",
        f"Pending restart: {'yes' if pending else 'no'}",
        f"Method: {shaping.METHODS[method][0]}, piece size {settings['fragment']}",
        f"Activity rows: {activity_rows:,d} / {LOG_MAX_ENTRIES:,d}",
        f"Activity capacity reached: {'Yes' if activity_rows >= LOG_MAX_ENTRIES else 'No'}",
        f"Remembered sites: {remembered}",
        f"Default port: {'yes' if settings['port'] == 8881 else 'no'}",
        f"Secure DNS: {onoff(not settings['no_doh'])}"
        + (" (signing in to a network)" if signing_in else ""),
        f"Ordinary DNS as backup: {onoff(settings['dns_fallback'])}",
        f"Custom resolver: {'yes' if custom_resolver else 'no'}",
        *(_health(health) if health else ()),
        *(usage.lines() if usage else ()),
        "Problems: " + (", ".join(map(seen, sorted(counts))) or "none"),
    ]
    return "\n".join(lines)

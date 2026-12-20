"""Find out whether a newer HelloShard has been released.

The only request HelloShard makes for itself. It asks GitHub for the latest
release metadata without sending Activity or preferences. It never installs packages.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from pathlib import Path

from helloshard import REPOSITORY, __version__

RELEASES_URL = f"{REPOSITORY}/releases/latest"
_API_URL = "https://api.github.com/repos/SpiderX09/HelloShard/releases/latest"
_MAX_REPLY = 1 << 20


# Added by the package; the user may delete it to stop updates from apt.
APT_SOURCES = Path("/etc/apt/sources.list.d/helloshard.sources")


def from_flathub():
    """True in the Flathub build, whose manifest says so. Flathub delivers
    its updates, so HelloShard never asks GitHub for them there."""
    return os.environ.get("HELLOSHARD_UPDATES") == "flathub"


def comes_with_system_updates():
    """True when new versions install with the system's software updates."""
    return APT_SOURCES.exists()


def parse_version(text):
    """(major, minor, patch) from '2.1.0' or 'v2.1.0', or None."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", text) if isinstance(text, str) else None
    return tuple(int(part) for part in match.groups()) if match else None


def newer_version(timeout=10):
    """The latest version as text if it is newer than this one, else None.
    Never raises: being offline, or GitHub being blocked, is not a problem."""
    request = urllib.request.Request(_API_URL, headers={
        "Accept": "application/vnd.github+json", "User-Agent": "HelloShard"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            data = json.loads(reply.read(_MAX_REPLY))
        latest = parse_version(data.get("tag_name"))
    except Exception:
        return None
    if latest is None or latest <= parse_version(__version__):
        return None
    return ".".join(str(part) for part in latest)

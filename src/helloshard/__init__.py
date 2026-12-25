"""HelloShard proxy engine and desktop application."""
from __future__ import annotations

import os

__version__ = "2.24.3"
APP_ID = "io.github.SpiderX09.HelloShard"
REPOSITORY = "https://github.com/SpiderX09/HelloShard"


def in_flatpak():
    """True inside the Flatpak sandbox."""
    return os.path.exists("/.flatpak-info")

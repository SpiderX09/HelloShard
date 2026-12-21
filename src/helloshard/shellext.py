"""GNOME's Quick Settings toggle, packaging/shell-extension/.

The extension is JavaScript and runs inside GNOME Shell; it only shows and
sets the "proxy" action HelloShardApp exports on D-Bus. This module holds
its text, so that translations.py collects it with the app's, and writes
the compiled translations the deb installs with it:

    python3 -m helloshard.shellext locale DIR
"""
from __future__ import annotations

import sys
from pathlib import Path

from helloshard import i18n
from helloshard.i18n import N_

UUID = "helloshard@spiderx09.github.io"

# The extension's own text, as written in extension.js.
TEXT = (N_("Open HelloShard"), N_("Proxy is on"), N_("Proxy is off"),
        N_("Starting…"), N_("Stopping…"))


def write_locale(folder):
    """One helloshard.mo per language, as GNOME Shell's gettext reads them."""
    folder = Path(folder)
    for po in sorted(i18n.PO_DIR.glob("*.po")):
        entries = i18n.parse_po(po.read_text(encoding="utf-8"), po.name)
        target = folder / po.stem / "LC_MESSAGES" / "helloshard.mo"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(i18n.compile_po(entries))


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "locale":
        sys.exit(__doc__)
    write_locale(sys.argv[2])

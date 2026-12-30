"""Desktop bootstrap with a per-user single-instance guard."""
from __future__ import annotations

import sys

from helloshard import __version__, autostart, memory
from helloshard.linuxproxy import acquire_app_lock, recover_orphaned_proxy


def _recover():
    """Put back proxy settings left by a session that never got to clean up.

    Runs at login without a window. A running HelloShard holds the lock and
    owns those settings, so they are then left alone.
    """
    try:
        if acquire_app_lock():
            recover_orphaned_proxy()
    except Exception as exc:
        print(f"helloshard: {exc}", file=sys.stderr)
        return 1
    return 0


def _open(args):
    """``--open APP.desktop [--chromium]``: an app's HelloShard launcher."""
    from helloshard import apps
    from helloshard.linuxsettings import load_linux_settings
    from helloshard.settings import default_settings

    rest = args[args.index("--open") + 1:]
    if not rest or rest[0].startswith("--"):
        print("helloshard: --open needs an app, such as discord.desktop", file=sys.stderr)
        return 2
    from helloshard import skiplist
    settings = load_linux_settings() or default_settings()
    skip = skiplist.everything(skiplist.load(), settings["skip_local"])
    return apps.open_app(rest[0], "--chromium" in rest, skip=skip)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if "--version" in args:
        print(f"HelloShard {__version__}")
        return 0
    if "--recover" in args:
        return _recover()
    if "--open" in args:
        return _open(args)
    background = "--background" in args
    if "--login" in args:
        # The Flatpak's single login entry; see autostart.py.
        if not autostart.is_enabled():
            return _recover()
        background = True
    memory.limit_pools()
    try:
        from helloshard.ui import HelloShardApp
    except (ImportError, ValueError) as exc:
        print("HelloShard needs GTK 4 and libadwaita 1.5 or newer. On Ubuntu:\n"
              "  sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1\n"
              f"({exc})", file=sys.stderr)
        return 1
    return HelloShardApp(background=background,
                         turn_on="--turn-on" in args).run([sys.argv[0]])

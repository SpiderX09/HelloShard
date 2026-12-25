"""Open apps that ignore GNOME's proxy setting through HelloShard.

Adding an app writes a launcher next to it in the user's apps menu, such as
"Discord (HelloShard)". The launcher runs ``helloshard --open discord.desktop``,
which makes sure the proxy is on and then starts the app with the proxy
handed to it directly: in the standard proxy variables, and for apps built on
Chromium or Electron, which ignore those, as ``--proxy-server``.

The launcher files themselves are the list of added apps; nothing else
records them. The Flatpak cannot write launchers or start other apps, so
this is for the deb and source copies only.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from helloshard import APP_ID, in_flatpak
from helloshard.i18n import _

PREFIX = f"{APP_ID}.Open."
_HOST = "127.0.0.1"
_FIELD_CODE = re.compile(r"%([%fFuUdDnNickvm])")
# Files that sit next to every Chromium or Electron program.
_CHROMIUM_FILES = ("chrome_100_percent.pak", "v8_context_snapshot.bin",
                   "snapshot_blob.bin", "resources.pak")
# Programs and Flatpak apps known to be built on Chromium or Electron, for
# when their files cannot be looked at, such as behind a wrapper script.
_CHROMIUM_NAMES = {
    "brave", "brave-browser", "chrome", "chromium", "chromium-browser", "code",
    "codium", "discord", "element-desktop", "google-chrome", "google-chrome-stable",
    "microsoft-edge", "obsidian", "opera", "signal-desktop", "slack", "spotify",
    "teams", "vivaldi", "vivaldi-stable",
    "com.brave.Browser", "com.discordapp.Discord", "com.google.Chrome",
    "com.microsoft.Edge", "com.slack.Slack", "com.spotify.Client",
    "com.visualstudio.code", "com.vscodium.codium", "im.riot.Riot",
    "md.obsidian.Obsidian", "org.chromium.Chromium", "org.signal.Signal",
}


@dataclass
class Launcher:
    """One added app, read back from its launcher file."""
    path: Path
    opens: str          # the app's desktop ID, such as discord.desktop
    chromium: bool
    name: str           # the app's own name


def _data_home():
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")


def folder():
    return _data_home() / "applications"


def available():
    return not in_flatpak()


# ── Building the command ────────────────────────────────────────────────────
def proxy_url(port):
    return f"http://{_HOST}:{port}"


def environment(port, skip=()):
    """The standard proxy variables, in both spellings programs look for.
    `skip` are the sites that skip HelloShard, from skiplist.everything()."""
    from helloshard import skiplist
    url = proxy_url(port)
    values = {"http_proxy": url, "https_proxy": url, "ftp_proxy": url,
              "no_proxy": skiplist.no_proxy(skip or skiplist.LOOPBACK)}
    values.update({key.upper(): value for key, value in values.items()})
    return values


def exec_args(exec_line):
    """An Exec line as a list, without field codes such as %U."""
    args = []
    for arg in shlex.split(exec_line):
        if arg in ("@@", "@@u", "@@f"):
            continue        # these wrap the field codes Flatpak apps take
        # A code may also be part of an argument, as in --uri=%u.
        text = _FIELD_CODE.sub(lambda code: "%" if code[1] == "%" else "", arg)
        if text or not arg:
            args.append(text)
    return args


def command(exec_line, port, chromium, skip=()):
    """What to run: the app's own command, plus the Chromium options if wanted."""
    from helloshard import skiplist
    args = exec_args(exec_line)
    if chromium:
        args.append(f"--proxy-server={proxy_url(port)}")
        if skip:
            args.append(f"--proxy-bypass-list={skiplist.chromium_bypass(skip)}")
    return args


def _flatpak_app(args):
    """The Flatpak app ID in a ``flatpak run`` command, or None."""
    if not args or Path(args[0]).name != "flatpak" or "run" not in args:
        return None
    for arg in args[args.index("run") + 1:]:
        if not arg.startswith("-"):
            return arg
    return None


def _looks_like_chromium(directory, depth=0):
    try:
        names = {entry.name for entry in os.scandir(directory)}
    except OSError:
        return False
    if names & set(_CHROMIUM_FILES):
        return True
    if depth >= 3:
        return False
    for entry in ("bin", "lib", "share", "extra"):
        if entry in names and _looks_like_chromium(Path(directory, entry), depth + 1):
            return True
    return False


def _programs_in_script(path):
    """Absolute paths a wrapper script runs."""
    try:
        with open(path, "rb") as script:
            head = script.read(4096)
    except OSError:
        return []
    if not head.startswith(b"#!"):
        return []
    return [Path(found.decode()) for found in re.findall(rb"(/[\w.+/-]+)", head)[1:]]


def is_chromium(exec_line):
    """Best guess at whether the app is built on Chromium or Electron."""
    try:
        args = exec_args(exec_line)
    except ValueError:
        return False
    if not args:
        return False
    app_id = _flatpak_app(args)
    if app_id is not None:
        if app_id in _CHROMIUM_NAMES:
            return True
        for root in (Path.home() / ".local/share/flatpak", Path("/var/lib/flatpak")):
            if _looks_like_chromium(root / "app" / app_id / "current" / "active" / "files"):
                return True
        return False
    program = args[0] if args[0] != "env" else next(
        (a for a in args[1:] if "=" not in a and not a.startswith("-")), "")
    if Path(program).name in _CHROMIUM_NAMES:
        return True
    found = shutil_which(program)
    if found is None:
        return False
    real = Path(found).resolve()
    if _looks_like_chromium(real.parent):
        return True
    return any(_looks_like_chromium(Path(p).resolve().parent)
               for p in _programs_in_script(real) if Path(p).exists())


def shutil_which(program):
    if "/" in program:
        return program if os.access(program, os.X_OK) else None
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory or ".") / program
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


# ── Launcher files ──────────────────────────────────────────────────────────
def _launcher_path(desktop_id):
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", desktop_id.removesuffix(".desktop"))
    return folder() / f"{PREFIX}{safe}.desktop"


def _helloshard_command():
    from helloshard.autostart import _command
    return _command()


def _escape(value):
    """A value for a desktop file's Name or Comment."""
    return value.replace("\\", "\\\\").replace("\n", " ")


def _unescape(value):
    return value.replace("\\\\", "\\")


def write(desktop_id, name, icon, chromium):
    """Add the app's launcher, or rewrite it. Returns its path."""
    path = _launcher_path(desktop_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    flag = " --chromium" if chromium else ""
    helloshard = _helloshard_command()
    lines = [
        "[Desktop Entry]", "Type=Application",
        f"Name={_escape(_('{app} (HelloShard)').format(app=name))}",
        f"Comment={_escape(_('Opens {app} through HelloShard').format(app=name))}",
        f"Exec={helloshard} --open {shlex.quote(desktop_id)}{flag}",
        # Hidden from the menu while HelloShard is not installed.
        f"TryExec={shlex.split(helloshard)[0]}",
        f"Icon={icon or 'helloshard'}", "Terminal=false", "StartupNotify=true",
        f"X-HelloShard-Opens={desktop_id}",
        f"X-HelloShard-Name={_escape(name)}",
        f"X-HelloShard-Chromium={'true' if chromium else 'false'}",
    ]
    temporary = path.with_suffix(".tmp")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    temporary.replace(path)
    return path


def _read(path):
    values = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                values.setdefault(key.strip(), value)
    except (OSError, UnicodeDecodeError):
        return None
    if not values.get("X-HelloShard-Opens"):
        return None
    return Launcher(path, values["X-HelloShard-Opens"],
                    values.get("X-HelloShard-Chromium") == "true",
                    _unescape(values.get("X-HelloShard-Name", "")) or values["X-HelloShard-Opens"])


def added():
    """The added apps, by name."""
    found = [_read(path) for path in folder().glob(f"{PREFIX}*.desktop")]
    return sorted((launcher for launcher in found if launcher),
                  key=lambda launcher: launcher.name.casefold())


def remove(launcher):
    launcher.path.unlink(missing_ok=True)


# ── Opening an app ──────────────────────────────────────────────────────────
_PATH = "/" + APP_ID.replace(".", "/")


def running_port():
    """The port HelloShard's proxy is on, or None while it is off.

    HelloShard itself is asked, over the user's own D-Bus. Something else may
    be listening on the port in Settings, and the app's traffic must not go
    there; and a changed port only applies once the proxy restarts.
    """
    from gi.repository import Gio, GLib

    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        (_enabled, _type, state), = bus.call_sync(
            APP_ID, _PATH, "org.gtk.Actions", "Describe",
            GLib.Variant("(s)", ("port",)), GLib.VariantType("((bgav))"),
            Gio.DBusCallFlags.NO_AUTO_START, 5000, None).unpack()
    except GLib.Error:
        return None         # not running, or an older version
    return state[0] or None if state else None


def _say(title, text):
    """Tell the user, who started this from the apps menu, not a terminal."""
    from gi.repository import Gio, GLib

    print(f"helloshard: {title}. {text}", flush=True)
    try:
        Gio.bus_get_sync(Gio.BusType.SESSION, None).call_sync(
            "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications", "Notify",
            GLib.Variant("(susssasa{sv}i)", (
                "HelloShard", 0, "helloshard", title, text, [],
                {"desktop-entry": GLib.Variant("s", APP_ID)}, -1)),
            None, Gio.DBusCallFlags.NONE, 5000, None)
    except GLib.Error:
        pass


def _turn_proxy_on():
    """Ask a running HelloShard to turn the proxy on, or start one that does."""
    from gi.repository import Gio, GLib

    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    running = bus.call_sync(
        "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
        "NameHasOwner", GLib.Variant("(s)", (APP_ID,)), GLib.VariantType("(b)"),
        Gio.DBusCallFlags.NONE, 5000, None).unpack()[0]
    if running:
        bus.call_sync(
            APP_ID, _PATH, "org.gtk.Actions", "Activate",
            GLib.Variant("(sava{sv})", ("start-proxy", [], {})), None,
            Gio.DBusCallFlags.NONE, 5000, None)
    else:
        subprocess.Popen([*shlex.split(_helloshard_command()), "--background"],
                         start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def desktop_app_info():
    """GioUnix.DesktopAppInfo where GLib has it (2.86 on), else Gio's."""
    import gi
    from gi.repository import Gio, GLib

    # GLib 2.80 already has a GioUnix, but a partial one whose methods
    # cannot be called on an app; it moved there properly in 2.86.
    if GLib.check_version(2, 86, 0) is not None:
        return Gio.DesktopAppInfo
    try:
        gi.require_version("GioUnix", "2.0")
        from gi.repository import GioUnix
        return GioUnix.DesktopAppInfo
    except (ValueError, ImportError):
        return Gio.DesktopAppInfo


def find_app(desktop_id):
    """An installed app by its desktop ID, or None."""
    try:
        return desktop_app_info().new(desktop_id)
    except TypeError:
        return None


def _app_info(desktop_id):
    return find_app(desktop_id)


def open_app(desktop_id, chromium, wait=15.0, skip=()):
    """Turn the proxy on if needed, then start the app through it.

    Returns an exit status. If the proxy does not come up, the app is not
    started without it, and a notification says so.
    """
    from gi.repository import GLib

    info = _app_info(desktop_id)
    if info is None:
        _say(_("The app could not be opened"),
             _("{app} is no longer installed.").format(app=desktop_id))
        return 1
    name = info.get_name() or desktop_id
    port = running_port()
    if port is None:
        try:
            _turn_proxy_on()
        except (GLib.Error, OSError) as exc:
            _say(_("{app} was not opened").format(app=name),
                 getattr(exc, "message", str(exc)))
            return 1
        deadline = time.monotonic() + wait
        while (port := running_port()) is None:
            if time.monotonic() >= deadline:
                _say(_("{app} was not opened").format(app=name),
                     _("The proxy did not turn on. Quit HelloShard, open it again "
                       "and start the proxy there to see why."))
                return 1
            time.sleep(0.2)
    try:
        args = command(info.get_string("Exec") or "", port, chromium, skip)
        if not exec_args(info.get_string("Exec") or ""):
            raise ValueError
    except ValueError:
        _say(_("{app} was not opened").format(app=name),
             _("Its entry in the apps menu has no usable command."))
        return 1
    workdir = info.get_string("Path") or None
    from helloshard.i18n import environment_for_others
    env = {**environment_for_others(os.environ), **environment(port, skip)}
    try:
        subprocess.Popen(args, env=env, cwd=workdir,
                         start_new_session=True, stdin=subprocess.DEVNULL)
    except OSError as exc:
        _say(_("{app} was not opened").format(app=name), str(exc))
        return 1
    return 0

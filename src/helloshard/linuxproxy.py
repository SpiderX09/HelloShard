"""Per-user GNOME proxy control for the Linux port.

The adapter uses ``gsettings`` and changes only the current GNOME user. Before
applying HelloShard's localhost proxy it records the exact values it will touch in
XDG_STATE_HOME. Restore is footprint-aware: a key is put back only when it
still contains the value HelloShard applied, so a user's later edit is preserved.

The adapter supports GNOME sessions and deliberately does not modify proxy
settings at import time.
"""
from __future__ import annotations

import ast
import contextlib
import fcntl
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile

from helloshard import in_flatpak


class UnrecordableProxyValue(ValueError):
    """Raised when the existing GNOME proxy state cannot be safely recorded."""


_VERSION = 1
_ROOT = "org.gnome.system.proxy"


def _resolve_state_dir(value=None, home=None):
    """Use XDG_STATE_HOME only when it is set to an absolute path."""
    if value:
        path = Path(value)
        if path.is_absolute():
            return path
    return (Path.home() if home is None else Path(home)) / ".local/state"


def _state_home():
    if in_flatpak():
        # The Flatpak sees the host's folder (see its manifest) and shares it
        # with the deb, so the two keep one lock and one recovery file and can
        # never run at once.
        # The manifest can only name the default place, ~/.local/state.
        return _resolve_state_dir(None)
    return _resolve_state_dir(os.environ.get("XDG_STATE_HOME"))


_STATE_DIR = _state_home() / "sniper"
_BASELINE = _STATE_DIR / "proxy-restore.json"
_LOCK = _STATE_DIR / "proxy-restore.lock"
_APP_LOCK = _STATE_DIR / "app.lock"
_APP_LOCK_HANDLE = None
_GUARD = None
_TOUCH = (
    (_ROOT, "mode"),
    (_ROOT, "autoconfig-url"),
    (f"{_ROOT}.http", "enabled"),
    (f"{_ROOT}.http", "host"),
    (f"{_ROOT}.http", "port"),
    (f"{_ROOT}.https", "host"),
    (f"{_ROOT}.https", "port"),
    # Manual mode makes these live as well, and HelloShard serves neither, so
    # it empties them while on. Left as they were, they could send apps to a
    # proxy another program set and no longer runs: Firefox, for one, sends
    # WebSockets (wss://) to the SOCKS proxy.
    (f"{_ROOT}.ftp", "host"),
    (f"{_ROOT}.ftp", "port"),
    (f"{_ROOT}.socks", "host"),
    (f"{_ROOT}.socks", "port"),
    # Last, so it is set first: the exceptions are in place before the mode.
    (_ROOT, "ignore-hosts"),
)
_IGNORE = f"{_ROOT}|ignore-hosts"
_PROXIES = tuple(f"{_ROOT}.{kind}" for kind in ("http", "https", "ftp", "socks"))
# Keys that recovery files written by older versions do not have: such a
# version left them alone, so there is nothing of theirs to put back.
_ADDED_LATER = frozenset((
    _IGNORE,                                                  # 2.7
    f"{_ROOT}.ftp|host", f"{_ROOT}.ftp|port",                 # 2.9.3
    f"{_ROOT}.socks|host", f"{_ROOT}.socks|port",
))


def _parse_list(text):
    """A gsettings string list, as printed, into a Python list."""
    text = text.strip()
    if text.startswith("@as "):
        text = text[4:]
    try:
        value = ast.literal_eval(text)
    except (ValueError, SyntaxError):
        return []
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _format_list(values):
    return "[" + ", ".join(repr(str(v)) for v in values) + "]"


def _ignore_hosts(original, skip):
    """GNOME's exceptions while on: the ones already there, then ours."""
    return _format_list(dict.fromkeys(_parse_list(original) + list(skip)))


def _ensure_gnome():
    if not sys.platform.startswith("linux"):
        raise RuntimeError("The GNOME proxy adapter is available on Linux only.")
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        raise RuntimeError("No desktop D-Bus session was found; open HelloShard from your Ubuntu desktop.")
    desktops = os.environ.get("XDG_CURRENT_DESKTOP", "").lower().replace(";", ":").split(":")
    if "gnome" not in desktops:
        raise RuntimeError("This first Linux version supports GNOME desktop sessions only.")
    if not shutil_which("gsettings"):
        raise RuntimeError("gsettings is missing; install the GNOME settings tools.")


def shutil_which(name):
    # Avoid another dependency in the portable Python build.
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory or ".") / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _get(schema, key):
    result = subprocess.run(
        ["gsettings", "get", schema, key], check=True, timeout=10,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    return result.stdout.strip()


def _arm_guard():
    """Hold the same app lock through recovery, even if the owner dies."""
    global _GUARD
    if _APP_LOCK_HANDLE is None:
        return  # standalone adapter calls do not own an app session
    if _GUARD is not None:
        if _GUARD.poll() is None:
            return
        _disarm_guard()
    script = Path(__file__).resolve().parents[1] / "watch_proxy.py"
    lock_fd = _APP_LOCK_HANDLE.fileno()
    child = subprocess.Popen(
        [sys.executable, "-I", str(script), str(lock_fd)], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, pass_fds=(lock_fd,),
        start_new_session=True,
    )
    try:
        ready = select.poll()
        ready.register(child.stdout, select.POLLIN)
        if not ready.poll(5000) or child.stdout.read(1) != b"R":
            raise RuntimeError("HelloShard could not start crash recovery.")
    except BaseException:
        child.kill()
        child.wait()
        child.stdin.close()
        raise
    finally:
        child.stdout.close()
    _GUARD = child


def _disarm_guard():
    global _GUARD
    if _GUARD is None:
        return
    child, _GUARD = _GUARD, None
    with contextlib.suppress(BrokenPipeError):
        with child.stdin:
            child.stdin.write(b"D")
    try:
        child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        # The baseline is already restored. A stalled helper must not
        # keep the instance lock or block shutdown indefinitely.
        child.kill()
        child.wait()


def _set(schema, key, value):
    subprocess.run(
        ["gsettings", "set", schema, key, value], check=True, timeout=10,
        # On a crash, delay EOF until any in-flight writer has finished.
        pass_fds=(_GUARD.stdin.fileno(),) if _GUARD else (),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def _set_checked(schema, key, value):
    """dconf can lose its session bus and still let gsettings exit zero."""
    _set(schema, key, value)
    reported = _get(schema, key)
    if reported == value:
        return reported
    if key == "ignore-hosts" and _parse_list(reported) == _parse_list(value):
        return reported
    raise OSError(f"GNOME did not confirm the proxy setting {schema}.{key}.")


def _read_baseline():
    try:
        data = json.loads(_BASELINE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Cannot read HelloShard's GNOME proxy recovery file: {exc}") from exc
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != _VERSION:
        raise RuntimeError("HelloShard found an unknown GNOME proxy recovery file and left settings untouched.")
    _validate_record(data)
    return data


def _validate_record(data):
    """Validate every saved value before restoring the first key."""
    from gi.repository import Gio, GLib

    source = Gio.SettingsSchemaSource.get_default()
    original, applied = data.get("original"), data.get("applied")
    invalid = "HelloShard found an incomplete or invalid proxy recovery file. Settings were left untouched."
    if not isinstance(original, dict) or not isinstance(applied, dict):
        raise RuntimeError(invalid)
    for schema, key in _TOUCH:
        ident = f"{schema}|{key}"
        if ident in _ADDED_LATER and ident not in original and ident not in applied:
            continue
        schema_info = source.lookup(schema, True) if source else None
        if not schema_info or not schema_info.has_key(key):
            raise RuntimeError("A required GNOME proxy setting is unavailable.")
        spec = schema_info.get_key(key)
        values = [original.get(ident), applied.get(ident)]
        if ident == _IGNORE and "pending_ignore" in data:
            values.append(data["pending_ignore"])
        for value in values:
            if not isinstance(value, str) or "\x00" in value:
                raise RuntimeError(invalid)
            try:
                parsed = GLib.Variant.parse(spec.get_value_type(), value, None, None)
            except GLib.Error as exc:
                raise RuntimeError(invalid) from exc
            if not spec.range_check(parsed):
                raise RuntimeError(invalid)


def _write_baseline(data):
    _STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(_STATE_DIR, 0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=".proxy-restore-", dir=_STATE_DIR)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, _BASELINE)
        dir_fd = os.open(_STATE_DIR, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sync_state_dir():
    """Persist state-directory entry changes such as removing the baseline."""
    dir_fd = os.open(_STATE_DIR, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


@contextlib.contextmanager
def _state_lock():
    _STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(_STATE_DIR, 0o700)
    with _LOCK.open("a", encoding="ascii") as handle:
        os.chmod(_LOCK, 0o600)
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def acquire_app_lock():
    """Hold a per-user lock for the process lifetime; reject duplicate apps."""
    global _APP_LOCK_HANDLE
    if _APP_LOCK_HANDLE is not None:
        return True

    _STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(_STATE_DIR, 0o700)
    handle = _APP_LOCK.open("a", encoding="ascii")
    try:
        os.chmod(_APP_LOCK, 0o600)
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return False
    except OSError:
        handle.close()
        raise

    # Keep the open file description alive for the life of the app. The OS
    # releases the advisory lock automatically after a crash or power loss.
    _APP_LOCK_HANDLE = handle
    return True


def _names_proxy(values, schemas):
    """Whether any of `schemas` has both a host and a port in `values`."""
    return any(values[f"{schema}|host"] != "''" and values[f"{schema}|port"] != "0"
               for schema in schemas)


def _restore_locked():
    data = _read_baseline()
    if data is None:
        return "already"
    original, applied = data["original"], data["applied"]
    live = {ident: _get(*ident.split("|")) for schema, key in _TOUCH
            if (ident := f"{schema}|{key}") in original}
    # A proxy someone else set up while HelloShard was on stays whole, as host
    # and port belong together. It also stays in use, which takes manual mode,
    # but not half a proxy: that could leave the user offline.
    theirs = {ident.split("|")[0] for ident, value in live.items()
              if ident.split("|")[0] != _ROOT
              and value not in (original[ident], applied[ident])}
    in_use = _names_proxy(live, theirs)
    changed = False
    for schema, key in _TOUCH:
        ident = f"{schema}|{key}"
        if ident not in original:
            continue  # older records predate this key
        now = live[ident]
        if now == original[ident] or schema in theirs or (in_use and key == "mode"):
            continue
        if now == applied[ident] or (ident == _IGNORE and now == data.get("pending_ignore")):
            _set_checked(schema, key, original[ident])
            changed = True
    _BASELINE.unlink(missing_ok=True)
    _sync_state_dir()
    return "restored" if changed else "kept"


def proxy_enable(addr, skip=()):
    """Apply a GNOME manual HTTP proxy after durably recording its baseline,
    with no FTP or SOCKS proxy. `skip` are the exceptions to add to GNOME's
    own. Returns whether this set a proxy of the user's own aside."""
    _ensure_gnome()
    with _state_lock():
        _restore_locked()
        host, _, port_text = addr.rpartition(":")
        if not host or not port_text.isdigit():
            raise ValueError(f"Invalid local proxy address: {addr}")
        applied = {
            f"{_ROOT}|mode": "'manual'",
            f"{_ROOT}|autoconfig-url": "''",
            f"{_ROOT}.http|enabled": "true",
            f"{_ROOT}.http|host": repr(host),
            f"{_ROOT}.http|port": str(int(port_text)),
            f"{_ROOT}.https|host": repr(host),
            f"{_ROOT}.https|port": str(int(port_text)),
            f"{_ROOT}.ftp|host": "''",
            f"{_ROOT}.ftp|port": "0",
            f"{_ROOT}.socks|host": "''",
            f"{_ROOT}.socks|port": "0",
        }
        try:
            original = {f"{schema}|{key}": _get(schema, key) for schema, key in _TOUCH}
        except (OSError, subprocess.SubprocessError) as exc:
            raise UnrecordableProxyValue(f"Could not read all current GNOME proxy settings: {exc}") from exc
        if (original[f"{_ROOT}|mode"] == "'manual'"
                and original[f"{_ROOT}.http|host"] == applied[f"{_ROOT}.http|host"]
                and original[f"{_ROOT}.http|port"] == applied[f"{_ROOT}.http|port"]):
            # Our own address with no recovery file can only be a leftover.
            # Restoring it later would leave GNOME on a dead proxy.
            original[f"{_ROOT}|mode"] = "'none'"
        applied[_IGNORE] = _ignore_hosts(original[_IGNORE], skip)
        # Automatic needs no address: without one, GNOME looks for a proxy itself.
        old_mode = original[f"{_ROOT}|mode"]
        replaced = old_mode == "'auto'" or (
            old_mode == "'manual'" and _names_proxy(original, _PROXIES))
        data = {
            "version": _VERSION,
            "original": original,
            "applied": applied,
        }
        _validate_record(data)
        _arm_guard()
        _write_baseline(data)
        try:
            # Mode comes first in _TOUCH and is set last here, so apps never see
            # manual mode with somebody else's old host and port.
            for schema, key in reversed(_TOUCH):
                ident = f"{schema}|{key}"
                if applied[ident] == original[ident]:
                    continue
                reported = _set_checked(schema, key, applied[ident])
                if reported != applied[ident]:
                    # GNOME may serialize an empty string list as @as [].
                    applied[ident] = reported
                    _write_baseline(data)
        except (OSError, subprocess.SubprocessError) as exc:
            try:
                _restore_locked()
            except Exception:
                pass
            raise RuntimeError(f"Could not apply the GNOME desktop proxy: {exc}") from exc
        return replaced


def proxy_update_skip(skip):
    """Change the exceptions while the proxy is on. Leaves GNOME's list alone,
    and returns False, if something else changed it meanwhile."""
    _ensure_gnome()
    with _state_lock():
        data = _read_baseline()
        if data is None or _IGNORE not in data.get("original", {}):
            return False
        applied = data["applied"]
        live = _get(_ROOT, "ignore-hosts")
        if live != applied.get(_IGNORE) and live != data.get("pending_ignore"):
            return False
        if "pending_ignore" in data:
            # Reconcile an earlier interrupted write before another edit.
            applied[_IGNORE] = live
            del data["pending_ignore"]
            _write_baseline(data)
        value = _ignore_hosts(data["original"][_IGNORE], skip)
        if value == applied[_IGNORE]:
            return True
        # A crash can leave either side of the write live. Keep the last
        # confirmed value until GNOME has accepted the replacement.
        data["pending_ignore"] = value
        _write_baseline(data)
        applied[_IGNORE] = _set_checked(_ROOT, "ignore-hosts", value)
        del data["pending_ignore"]
        _write_baseline(data)
        return True


def proxy_restore():
    """Restore our original values, preserving any keys changed by the user."""
    _ensure_gnome()
    with _state_lock():
        result = _restore_locked()
        _disarm_guard()
        return result


def recover_orphaned_proxy():
    """Restore a baseline left by a previous unclean app exit, if present."""
    _ensure_gnome()
    with _state_lock():
        result = _restore_locked()
        return None if result == "already" else result

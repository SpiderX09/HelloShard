"""Crash tests confined to a private GNOME keyfile and temporary app state."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

from helloshard import linuxproxy as proxy
from test_regressions import _fake_gsettings


@pytest.mark.parametrize("damage", ["missing", "invalid", "range", "wrong_type"])
def test_invalid_late_key_leaves_every_setting_alone(tmp_path, monkeypatch, damage):
    _, writes = _fake_gsettings(tmp_path, monkeypatch)
    proxy.proxy_enable("127.0.0.1:8881")
    data = json.loads(proxy._BASELINE.read_text())
    old = data["original"]
    if damage == "missing":
        del old[proxy._IGNORE]
    elif damage == "invalid":
        old[proxy._IGNORE] = "[invalid"
    elif damage == "range":
        old[f"{proxy._ROOT}.socks|port"] = "65536"
    else:
        old[proxy._IGNORE] = []
    proxy._BASELINE.write_text(json.dumps(data))
    writes.clear()
    with pytest.raises(RuntimeError, match="invalid"):
        proxy.recover_orphaned_proxy()
    assert writes == []
    assert proxy._BASELINE.exists()


@pytest.mark.parametrize("write_completed", [False, True])
def test_interrupted_skip_change(tmp_path, monkeypatch, write_completed):
    values, _ = _fake_gsettings(tmp_path, monkeypatch)
    original = values[proxy._IGNORE]
    proxy.proxy_enable("127.0.0.1:8881", ["old.test"])
    put = proxy._set

    def interrupted(*args):
        if write_completed:
            put(*args)
        raise subprocess.TimeoutExpired("gsettings", 10)

    with monkeypatch.context() as patch:
        patch.setattr(proxy, "_set", interrupted)
        with pytest.raises(subprocess.TimeoutExpired):
            proxy.proxy_update_skip(["new.test"])
    proxy.recover_orphaned_proxy()
    assert values[proxy._IGNORE] == original


def test_failed_restore_can_be_retried(tmp_path, monkeypatch):
    values, _ = _fake_gsettings(tmp_path, monkeypatch)
    original = values.copy()
    proxy.proxy_enable("127.0.0.1:8881")
    put = proxy._set

    def interrupted(schema, key, value):
        if key == "port":
            raise OSError("interrupted")
        put(schema, key, value)

    with monkeypatch.context() as patch:
        patch.setattr(proxy, "_set", interrupted)
        with pytest.raises(OSError):
            proxy.proxy_restore()
    assert proxy._BASELINE.exists()
    proxy.recover_orphaned_proxy()
    assert values == original


def test_guard_start_failure_precedes_settings_changes(tmp_path, monkeypatch):
    _, writes = _fake_gsettings(tmp_path, monkeypatch)

    def unavailable():
        raise OSError("cannot start helper")

    monkeypatch.setattr(proxy, "_arm_guard", unavailable)
    with pytest.raises(OSError, match="cannot start helper"):
        proxy.proxy_enable("127.0.0.1:8881")
    assert not writes
    assert not proxy._BASELINE.exists()


def test_external_change_after_interrupted_skip_write(tmp_path, monkeypatch):
    values, _ = _fake_gsettings(tmp_path, monkeypatch)
    proxy.proxy_enable("127.0.0.1:8881", ["first.test"])

    def interrupted(*args):
        raise OSError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(proxy, "_set", interrupted)
        with pytest.raises(OSError):
            proxy.proxy_update_skip(["second.test"])
    values[proxy._IGNORE] = "['external.test']"
    assert not proxy.proxy_update_skip(["third.test"])
    proxy.proxy_restore()
    assert values[proxy._IGNORE] == "['external.test']"


@pytest.mark.parametrize("point", ["enable", "running", "restore", "both"])
def test_crash_in_private_desktop(tmp_path, point):
    src = Path(__file__).resolve().parents[1] / "src"
    env = dict(os.environ, HOME=str(tmp_path), XDG_STATE_HOME=str(tmp_path / "state"),
               XDG_CONFIG_HOME=str(tmp_path / "config"), GSETTINGS_BACKEND="keyfile",
               XDG_CURRENT_DESKTOP="GNOME", GIO_USE_VFS="local",
               PYTHONPATH=os.pathsep.join([str(src), *sys.path]))
    subprocess.run(["dbus-run-session", "--", sys.executable, __file__, point],
                   env=env, timeout=30, check=True)


def _exercise(point):
    root = proxy._ROOT
    proxy._set(root, "mode", "'auto'")
    proxy._set(root, "autoconfig-url", "'https://proxy.test/config'")
    proxy._set(root + ".socks", "host", "'before.test'")
    expected = {pair: proxy._get(*pair) for pair in proxy._TOUCH}
    owner = subprocess.Popen([sys.executable, __file__, "owner", point])
    try:
        assert owner.wait(timeout=12) == -signal.SIGKILL
    finally:
        if owner.poll() is None:
            owner.kill()
            owner.wait()
    if point == "both":
        assert proxy._BASELINE.exists()
        assert proxy._get(root, "mode") == "'manual'"
        from helloshard.app import main
        assert main(["--recover"]) == 0
    if point == "running":
        expected[root + ".socks", "host"] = "'user-edit.test'"
    deadline = time.monotonic() + 10
    while proxy._BASELINE.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not proxy._BASELINE.exists()
    assert {pair: proxy._get(*pair) for pair in proxy._TOUCH} == expected


def _owner(point):
    assert proxy.acquire_app_lock()
    put = proxy._set

    def crash_during_write(schema, key, value):
        put(schema, key, value)
        if key == "host":
            os.kill(os.getpid(), signal.SIGKILL)

    if point == "enable":
        proxy._set = crash_during_write
    proxy.proxy_enable("127.0.0.1:18881", ["example.test"])
    if point == "restore":
        proxy._set = crash_during_write
        proxy.proxy_restore()
    if point == "both":
        proxy._GUARD.kill()
        proxy._GUARD.wait()
    if point == "running":
        proxy._set(proxy._ROOT + ".socks", "host", "'user-edit.test'")
    os.kill(os.getpid(), signal.SIGKILL)


def test_silent_write_failure_keeps_record_until_retry(tmp_path, monkeypatch):
    values, _ = _fake_gsettings(tmp_path, monkeypatch)
    original = values.copy()
    proxy.proxy_enable("127.0.0.1:8881")
    with monkeypatch.context() as patch:
        patch.setattr(proxy, "_set", lambda *args: None)
        with pytest.raises(OSError, match="did not confirm"):
            proxy.proxy_restore()
    assert proxy._BASELINE.exists()
    assert proxy.recover_orphaned_proxy() == "restored"
    assert values == original


def test_unconfirmed_start_does_not_activate_manual_mode(tmp_path, monkeypatch):
    values, _ = _fake_gsettings(tmp_path, monkeypatch)
    original = values.copy()
    put = proxy._set

    def silent_failure(schema, key, value):
        if key != "host":
            put(schema, key, value)

    monkeypatch.setattr(proxy, "_set", silent_failure)
    with pytest.raises(RuntimeError, match="did not confirm"):
        proxy.proxy_enable("127.0.0.1:8881")
    assert values == original
    assert not proxy._BASELINE.exists()


if __name__ == "__main__":
    if (os.environ.get("GSETTINGS_BACKEND") != "keyfile"
            or proxy._STATE_DIR != Path.home() / "state" / "sniper"
            or os.environ.get("XDG_CONFIG_HOME") != str(Path.home() / "config")):
        sys.exit("Run this test through pytest in an isolated home.")
    if sys.argv[1] == "owner":
        _owner(sys.argv[2])
    else:
        _exercise(sys.argv[1])

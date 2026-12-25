"""Opening apps that ignore GNOME's proxy through HelloShard."""
from __future__ import annotations

import os
import stat

import pytest

from helloshard import app, apps

CODE = "/usr/share/code/code %F"
DISCORD = ("/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=discord "
           "com.discordapp.Discord @@u %U @@")


def test_field_codes_and_flatpak_markers_are_left_out():
    assert apps.exec_args(CODE) == ["/usr/share/code/code"]
    assert apps.exec_args(DISCORD) == [
        "/usr/bin/flatpak", "run", "--branch=stable", "--arch=x86_64",
        "--command=discord", "com.discordapp.Discord"]
    assert apps.exec_args('sh -c "echo 100%%"') == ["sh", "-c", "echo 100%"]


def test_the_chromium_option_is_added_only_when_wanted():
    assert apps.command(CODE, 8881, False) == ["/usr/share/code/code"]
    assert apps.command(CODE, 8881, True) == [
        "/usr/share/code/code", "--proxy-server=http://127.0.0.1:8881"]
    # For a Flatpak app the option goes after the app ID, to the app itself.
    assert apps.command(DISCORD, 9000, True)[-2:] == [
        "com.discordapp.Discord", "--proxy-server=http://127.0.0.1:9000"]


def test_proxy_variables_in_both_spellings():
    env = apps.environment(8881)
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        assert env[name] == "http://127.0.0.1:8881"
    assert "127.0.0.1" in env["no_proxy"] and env["NO_PROXY"] == env["no_proxy"]


def _program(path, text="#!/bin/sh\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_chromium_is_recognised_by_its_files(tmp_path):
    electron = _program(tmp_path / "opt" / "chat" / "chat")
    (electron.parent / "chrome_100_percent.pak").write_bytes(b"")
    plain = _program(tmp_path / "opt" / "game" / "game")
    wrapper = _program(tmp_path / "bin" / "chat-launcher",
                       f"#!/bin/sh\nexec {electron} \"$@\"\n")
    assert apps.is_chromium(f"{electron} %U")
    assert apps.is_chromium(str(wrapper))
    assert not apps.is_chromium(f"{plain} %U")
    assert apps.is_chromium(DISCORD)                       # a known Flatpak app
    assert not apps.is_chromium("/usr/bin/flatpak run org.example.Unknown")
    assert not apps.is_chromium("")


@pytest.fixture
def data_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    return tmp_path


def test_launchers_are_written_read_back_and_removed(data_home):
    assert apps.added() == []
    path = apps.write("com.example.Odd Name.desktop", "Odd\nApp", "chat", True)
    assert path.parent == data_home / "applications"
    assert path.name.startswith(apps.PREFIX) and " " not in path.name
    text = path.read_text(encoding="utf-8")
    assert "Name=Odd App (HelloShard)\n" in text
    assert "--open 'com.example.Odd Name.desktop' --chromium\n" in text
    assert "Icon=chat\n" in text
    assert "\nTryExec=/usr/" in text
    (launcher,) = apps.added()
    assert (launcher.opens, launcher.chromium, launcher.name) == (
        "com.example.Odd Name.desktop", True, "Odd App")
    apps.write("com.example.Odd Name.desktop", "Odd App", None, False)
    assert apps.added()[0].chromium is False                # rewritten in place
    assert len(list((data_home / "applications").iterdir())) == 1
    apps.remove(apps.added()[0])
    assert apps.added() == []


class FakeInfo:
    def __init__(self, exec_line):
        self.values = {"Exec": exec_line}

    def get_name(self):
        return "Code"

    def get_string(self, key):
        return self.values.get(key)


@pytest.fixture
def launches(monkeypatch):
    started = []
    monkeypatch.setattr(apps.subprocess, "Popen",
                        lambda args, **kwargs: started.append((args, kwargs)))
    monkeypatch.setattr(apps, "_app_info", lambda desktop_id: FakeInfo(CODE))
    monkeypatch.setattr(apps, "_say", lambda title, text: said.append(title))
    said.clear()
    return started


said = []


def test_an_app_opens_through_a_running_proxy(launches, monkeypatch):
    monkeypatch.setattr(apps, "running_port", lambda: 8881)
    monkeypatch.setattr(apps, "_turn_proxy_on", lambda: pytest.fail("already on"))
    assert apps.open_app("code.desktop", True) == 0
    ((args, kwargs),) = launches
    assert args == ["/usr/share/code/code", "--proxy-server=http://127.0.0.1:8881"]
    assert kwargs["env"]["https_proxy"] == "http://127.0.0.1:8881"
    assert kwargs["env"]["PATH"] == os.environ["PATH"]


def test_the_proxy_is_turned_on_first(launches, monkeypatch):
    state = {"on": False}
    monkeypatch.setattr(apps, "running_port", lambda: 9001 if state["on"] else None)
    monkeypatch.setattr(apps, "_turn_proxy_on", lambda: state.update(on=True))
    assert apps.open_app("code.desktop", False) == 0
    assert launches[0][0] == ["/usr/share/code/code"]
    # The port the proxy really is on, whatever Settings say by now.
    assert launches[0][1]["env"]["https_proxy"] == "http://127.0.0.1:9001"


def test_without_a_proxy_the_app_is_not_started(launches, monkeypatch):
    monkeypatch.setattr(apps, "running_port", lambda: None)
    monkeypatch.setattr(apps, "_turn_proxy_on", lambda: None)
    assert apps.open_app("code.desktop", False, wait=0.3) == 1
    assert launches == [] and said == ["Code was not opened"]


def test_an_uninstalled_app_is_reported(launches, monkeypatch):
    monkeypatch.setattr(apps, "_app_info", lambda desktop_id: None)
    assert apps.open_app("gone.desktop", False) == 1
    assert said == ["The app could not be opened"]


def test_the_open_option_passes_on_the_skip_list(monkeypatch):
    seen = []
    monkeypatch.setattr(apps, "open_app",
                        lambda *args, skip=(): seen.append((*args, skip)) or 0)
    monkeypatch.setattr("helloshard.linuxsettings.load_linux_settings",
                        lambda: {"port": 9123, "skip_local": False})
    monkeypatch.setattr("helloshard.skiplist.load", lambda: ["mybank.com"])
    assert app.main(["--open", "code.desktop", "--chromium"]) == 0
    assert seen == [("code.desktop", True,
                     ["localhost", "127.0.0.0/8", "::1", "mybank.com", "*.mybank.com"])]
    assert app.main(["--open"]) == 2

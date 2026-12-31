"""Keep the version number the same everywhere it appears."""
from __future__ import annotations

import os
import queue
import re
import struct
import subprocess
import sys

import pytest

import helloshard

import helloshard.dns_secure as dns_secure
import helloshard.routes as routes

_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_SRC = os.path.join(_ROOT, "src")


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _package_version():
    match = re.search(r"^Version: (\S+)$", _read("packaging", "debian", "control"), re.MULTILINE)
    assert match
    return match.group(1)


def test_linux_package_version_is_current_everywhere():
    version = _package_version()
    assert version == helloshard.__version__
    filename = f"helloshard-linux_{version}_all.deb"
    assert filename in _read("README.md")
    changelog = _read("CHANGELOG.md")
    releases = re.findall(r"^## (\d+\.\d+\.\d+(?:\+linux\d+)?) ", changelog, re.MULTILINE)
    assert releases and releases[0] == version


def test_app_icon_is_bundled_as_a_transparent_256px_png():
    with open(os.path.join(_ROOT, "packaging", "helloshard.png"), "rb") as icon:
        data = icon.read(26)
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", data[16:24]) == (256, 256)
    assert data[25] == 6  # PNG truecolor with alpha channel.


def test_doh_requests_identify_the_app_version(monkeypatch):
    assert dns_secure.USER_AGENT == "Mozilla/5.0 HelloShard/" + helloshard.__version__
    sent = []

    def fake_get(server_ip, path_with_query, headers, timeout, **kwargs):
        sent.append(headers)
        return 503, b""  # every endpoint fails immediately

    monkeypatch.setattr(dns_secure, "_fragmented_https_get", fake_get)
    monkeypatch.setattr(routes, "skip_unroutable", lambda ip: False)
    dns_secure.doh_lookup("example.com", "A", 1, queue.Queue())
    assert sent and all(h["User-Agent"] == "Mozilla/5.0 HelloShard/" + helloshard.__version__
                        for h in sent)


def test_no_version_number_is_hardcoded_in_dns():
    assert not re.search(r"HelloShard/\d", _read("src", "helloshard", "dns_secure.py"))


@pytest.mark.parametrize("name", ["dns", "dns_message", "dns_plain", "dns_rules", "dns_secure",
                                  "dns_state", "routes"])
def test_dns_imports_first_without_a_circular_import(name):
    code = f"import helloshard.{name}"
    proc = subprocess.run([sys.executable, "-c", code], env=dict(os.environ, PYTHONPATH=_SRC),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    assert proc.returncode == 0, proc.stderr


def test_install_commands_find_the_downloads_folder_in_every_language():
    """It is called Загрузки, Descargas or 下载 on a desktop in those languages."""
    commands = re.findall(r"^.*(?:apt|flatpak) install .*helloshard-linux_.*$", _read("README.md"), re.M)
    assert len(commands) == 2
    assert all('"$(xdg-user-dir DOWNLOAD)/helloshard-linux_' in command for command in commands)

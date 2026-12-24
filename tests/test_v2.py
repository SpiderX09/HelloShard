"""Tests for the 2.0 features."""
from __future__ import annotations

import io
import queue
import socket
import threading

import pytest

import helloshard
import helloshard.autostart as autostart
import helloshard.diagnostics as diagnostics
import helloshard.dns as dns
import helloshard.updates as updates
from helloshard.logformat import friendly_format
from helloshard.settings import default_settings

_FAIL = (dns._DNS_TRANSPORT_FAIL, None)


def _block_secure_dns(monkeypatch, outcomes):
    """Secure DNS gives `outcomes` by record type. Records any ordinary DNS."""
    used = []
    dns.clear_caches()
    monkeypatch.setattr(dns, "_doh_lookup",
                        lambda host, name, *a, **k: outcomes[name])
    for target in ("_resolve_via_public_udp", "_resolve_via_public_tcp"):
        monkeypatch.setattr(dns, target, lambda *a, _t=target, **k: used.append(_t))
    monkeypatch.setattr(dns, "_system_lookup",
                        lambda host: used.append("system") or "192.0.2.1")
    monkeypatch.setattr(dns, "_skip_unroutable", lambda ip: False)
    return used


def test_ordinary_dns_is_never_used_unless_allowed(monkeypatch):
    for outcomes in ({"A": _FAIL, "AAAA": _FAIL},
                     {"A": (dns._DNS_NODATA, 30), "AAAA": _FAIL}):
        for custom in (None, "https://dns.example/q"):
            used = _block_secure_dns(monkeypatch, outcomes)
            with pytest.raises(OSError):
                dns.resolve_doh("a.example", True, queue.Queue(), custom_doh_url=custom)
            assert used == []


def test_ordinary_dns_is_used_when_allowed(monkeypatch):
    used = _block_secure_dns(monkeypatch, {"A": _FAIL, "AAAA": _FAIL})
    assert dns.resolve_doh("a.example", True, queue.Queue(),
                           allow_fallback=True) == "192.0.2.1"
    assert "_resolve_via_public_udp" in used and used[-1] == "system"


def test_a_custom_resolver_never_falls_back_even_when_allowed(monkeypatch):
    used = _block_secure_dns(monkeypatch, {"A": _FAIL, "AAAA": _FAIL})
    with pytest.raises(OSError):
        dns.resolve_doh("a.example", True, queue.Queue(), allow_fallback=True,
                        custom_doh_url="https://dns.example/q")
    assert used == []


def test_fallback_is_off_by_default():
    assert default_settings()["dns_fallback"] is False


def test_secure_dns_failures_are_counted_until_one_works(monkeypatch):
    replies = [OSError("blocked"), OSError("blocked"), None]

    def fake_get(*_args, **_kwargs):
        if replies[0] is not None:
            raise replies[0]
        return 200, b"x" * 12

    dns.clear_caches()
    monkeypatch.setattr(dns, "DOH_SERVERS", ["https://192.0.2.1/q"])
    monkeypatch.setattr(dns, "_fragmented_https_get", fake_get)
    monkeypatch.setattr(dns, "_skip_unroutable", lambda ip: False)
    monkeypatch.setattr(dns, "_parse_dns_response",
                        lambda *_: (dns._DNS_OK, ("192.0.2.2", 60)))
    counts = []
    while replies:
        dns._doh_lookup("a.example", "A", 1, queue.Queue())
        counts.append(dns.secure_dns_failures())
        replies.pop(0)
    dns.clear_caches()
    assert counts == [1, 2, 0]


def test_blocked_secure_dns_has_a_friendly_message():
    msg = f"Could not connect to a.example:443 -> {dns._secure_dns_error('a.example')}"
    assert friendly_format("ERROR", msg) == (
        "WARNING", "a.example — secure DNS unavailable")


def test_versions_are_parsed_strictly():
    assert updates.parse_version("v2.10.3") == (2, 10, 3)
    for bad in ("v1.2.1-linux15", "2.0", "", None, "v2.0.0-beta", 2):
        assert updates.parse_version(bad) is None


def test_updates_through_apt_follow_the_sources_file(monkeypatch, tmp_path):
    monkeypatch.setattr(updates, "APT_SOURCES", tmp_path / "helloshard.sources")
    assert not updates.comes_with_system_updates()
    (tmp_path / "helloshard.sources").write_text("Types: deb\n")
    assert updates.comes_with_system_updates()


def test_update_check(monkeypatch):
    def answer(body):
        monkeypatch.setattr(updates.urllib.request.OpenerDirector, "open",
                            lambda *a, **k: io.BytesIO(body))
        return updates.newer_version()

    assert answer(b'{"tag_name": "v99.0.0"}') == "99.0.0"
    assert answer(f'{{"tag_name": "v{helloshard.__version__}"}}'.encode()) is None
    assert answer(b'{"tag_name": "v0.1.0"}') is None
    for bad in (b"", b"[]", b"not json", b'{"tag_name": 5}', b"null"):
        with pytest.raises(updates.CheckFailed):
            answer(bad)


def test_the_update_check_goes_through_helloshard_while_it_is_on():
    """Where GitHub is blocked, only HelloShard's own proxy can reach it."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        asked = []

        def serve():
            conn, _ = server.accept()
            with conn:
                asked.append(conn.recv(4096).split(b"\r\n")[0])
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        with pytest.raises(updates.CheckFailed):
            updates.newer_version("127.0.0.1:%d" % server.getsockname()[1], timeout=5)
        thread.join(5)
    assert asked == [b"CONNECT api.github.com:443 HTTP/1.1"] or asked == [
        b"CONNECT api.github.com:443 HTTP/1.0"]


def test_turn_on_at_login(tmp_path, monkeypatch):
    environ = dict(autostart.os.environ, XDG_CONFIG_HOME=str(tmp_path))
    monkeypatch.setattr(autostart.os, "environ", environ)
    assert not autostart.is_enabled()
    autostart.set_enabled(True)
    assert autostart.is_enabled()
    assert "--background" in autostart._entry().read_text()
    autostart.set_enabled(False)
    autostart.set_enabled(False)
    assert not autostart.is_enabled()


def test_diagnostics_never_name_a_site():
    secret = "private-site.example"
    problems = {}
    for text in (f"Could not reach {secret}", f"{secret} — host does not exist",
                 f"{secret} — secure DNS unavailable", f"something about {secret}"):
        kind = diagnostics.classify(text)
        problems[kind] = problems.get(kind, 0) + 1
    report = diagnostics.report(default_settings(), True, True, 12, problems, "GTK 4")
    assert secret not in report
    assert "site unreachable ×1" in report and "other ×1" in report
    assert helloshard.__version__ in report


def test_the_flathub_build_never_asks_github(monkeypatch):
    monkeypatch.delenv("HELLOSHARD_UPDATES", raising=False)
    assert not updates.from_flathub()
    monkeypatch.setenv("HELLOSHARD_UPDATES", "flathub")
    assert updates.from_flathub()


def test_report_rejects_unknown_problem_labels():
    report = diagnostics.report(default_settings(), True, True, 8,
                                {"private.test:443": 2, "other": 1}, "GTK 4",
                                active=3, pending=True, matches=False)
    assert "private.test" not in report and "other ×3" in report
    assert "3 active" in report and "Pending restart: yes" in report
    assert "GNOME HTTP/HTTPS proxy: changed" in report


def test_connection_diagnosis_distinguishes_dns_and_transport_errors():
    for reason, kind in [
        ("name has no usable address", "site has no address"),
        ("name resolved only to IPv6 ::1, which has no usable route on this host", "no route"),
        ("Connection refused", "connection refused"),
        ("Connection to example.test timed out", "connection timeout"),
        ("secure DNS unavailable", "secure DNS unavailable"),
    ]:
        assert diagnostics.classify(f"Could not connect to example.test:443 -> {reason}") == kind

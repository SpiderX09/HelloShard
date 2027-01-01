"""Found by reading the whole program again after 2.24.0."""
from __future__ import annotations

import queue
import time

import pytest

from helloshard import (
    apps, dns, dns_rules, dns_secure, dns_state, events, finder, i18n, linuxproxy, proxy, skiplist)
from helloshard.server import ProxyServer
from test_apps import FakeInfo
from test_regressions import _client, _fake_gsettings, _read_until_closed, _serve

ROOT = "org.gnome.system.proxy"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


# ── Names that cannot exist ──────────────────────────────────────────────────
@pytest.mark.parametrize("name", ["a" * 64 + ".com", "a..example.com", ".example.com",
                                  "пример.рф", ".".join(["a" * 60] * 5)])
def test_an_impossible_name_is_not_a_secure_dns_failure(monkeypatch, name):
    # Any web page can link to one. Three made HelloShard say that secure DNS
    # is blocked, and "a..b.com" was looked up as "a.b.com".
    monkeypatch.setattr(dns_secure, "_fragmented_https_get",
                        lambda *args, **kwargs: pytest.fail("asked a server"))
    dns_state.clear_caches()
    for ask in (lambda: dns.resolve_doh(name, True, queue.Queue()),
                lambda: dns.connection_targets(name, True, queue.Queue(), None, False),
                lambda: dns.connection_targets(name, False, queue.Queue(), None, False)):
        with pytest.raises(OSError, match="not a valid site name"):
            ask()
    assert dns_state.secure_dns_failures() == 0 and not dns_state._doh_retry_at


def test_ordinary_names_pass():
    for name in ("example.com", "example.com.", "nas", "_dmarc.example.com", "a" * 63 + ".com"):
        dns_rules.check_name(name)


def test_an_impossible_name_reads_well():
    with pytest.raises(OSError) as error:
        dns_rules.check_name("a..b")
    assert events.shown(events.failed("a..b", 443, error.value)) == (
        "WARNING", "a..b: not a valid site name")


# ── Names in other alphabets ─────────────────────────────────────────────────
@pytest.mark.parametrize("typed, name", [
    ("почта.рф", "xn--80a1acny.xn--p1ai"), ("https://ПОЧТА.рф/a", "xn--80a1acny.xn--p1ai"),
    ("münchen.de", "xn--mnchen-3ya.de"), ("straße.de", "xn--strae-oqa.de"),
    ("example.com?x=1", "example.com"), ("https://example.com#top", "example.com")])
def test_sites_can_be_typed_as_people_write_them(typed, name):
    assert skiplist.clean(typed) == name
    assert finder.clean_site(typed) == name


@pytest.mark.parametrize("typed", ["my—bank.com", "мой банк.рф", "☃.com", "а..рф"])
def test_other_characters_are_still_refused(typed):
    assert skiplist.clean(typed) is None and finder.clean_site(typed) is None


# ── Plain HTTP ───────────────────────────────────────────────────────────────
@pytest.mark.parametrize("pause", [0, 0.1])
def test_a_second_request_does_not_cut_off_the_first_reply(pause):
    seen = []

    def site(sock):
        seen.append(sock.recv(4096))
        time.sleep(0.4)
        sock.sendall(OK)
        sock.close()

    request = b"GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: a\r\n\r\n" % _serve(site)
    client = _client()
    client.sendall(request)
    time.sleep(pause)
    client.sendall(request)
    assert _read_until_closed(client).endswith(b"ok")
    assert len(seen) == 1 and seen[0].count(b"GET") == 1


def test_an_address_reaches_the_site_byte_for_byte():
    seen = []

    def site(sock):
        seen.append(sock.recv(4096))
        sock.sendall(OK)
        sock.close()

    client = _client()
    client.sendall(b"GET http://127.0.0.1:%d/caf\xe9 HTTP/1.1\r\n\r\n" % _serve(site))
    _read_until_closed(client)
    assert seen[0].startswith(b"GET /caf\xe9 HTTP/1.1\r\n")


@pytest.mark.parametrize("request_", [
    b"POST http://127.0.0.1:1/ HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\n",
    b"CONNECT caf\xe9.example:443 HTTP/1.1\r\n\r\n",
    b"G\xe9T http://127.0.0.1:1/ HTTP/1.1\r\n\r\n"])
def test_requests_that_cannot_be_right_get_400(request_):
    client = _client()
    client.sendall(request_)
    assert b"400 Bad Request" in _read_until_closed(client)


def test_equal_lengths_are_one_length():
    assert proxy._body_length(b"Content-Length: 5\r\nContent-Length: 5\r\n\r\n") == 5


# ── GNOME's settings ─────────────────────────────────────────────────────────
def test_a_proxy_the_user_set_up_meanwhile_stays_on(tmp_path, monkeypatch):
    values, _order = _fake_gsettings(tmp_path, monkeypatch, **{f"{ROOT}|mode": "'none'"})
    linuxproxy.proxy_enable("127.0.0.1:8881")
    for kind in ("http", "https"):
        values[f"{ROOT}.{kind}|host"], values[f"{ROOT}.{kind}|port"] = "'proxy.work'", "3128"
    linuxproxy.proxy_restore()
    assert values[f"{ROOT}|mode"] == "'manual'"
    assert values[f"{ROOT}.http|host"] == values[f"{ROOT}.https|host"] == "'proxy.work'"


def test_another_local_proxy_keeps_its_host(tmp_path, monkeypatch):
    # Only the port differs from HelloShard's, so the host looked like ours.
    values, _order = _fake_gsettings(tmp_path, monkeypatch, **{f"{ROOT}|mode": "'none'"})
    linuxproxy.proxy_enable("127.0.0.1:8881")
    values[f"{ROOT}.http|port"] = "10808"
    linuxproxy.proxy_restore()
    assert values[f"{ROOT}|mode"] == "'manual'"
    assert (values[f"{ROOT}.http|host"], values[f"{ROOT}.http|port"]) == ("'127.0.0.1'", "10808")
    assert values[f"{ROOT}.https|host"] == "''"        # HelloShard's own never stays


@pytest.mark.parametrize("own, paused", [
    ({"mode": "'manual'", "http|host": "'proxy.work'", "http|port": "3128"}, True),
    ({"mode": "'manual'", "socks|host": "'127.0.0.1'", "socks|port": "1080"}, True),
    ({"mode": "'auto'", "autoconfig-url": "'https://proxy.work/wpad.dat'"}, True),
    ({"mode": "'auto'"}, True),             # GNOME then looks for one by itself
    ({"mode": "'manual'"}, False),          # switched on, but nothing entered
    ({"mode": "'none'", "http|host": "'proxy.work'", "http|port": "3128"}, False),
])
def test_start_says_that_your_own_proxy_is_paused(tmp_path, monkeypatch, own, paused):
    # Set aside without a word, it left people offline where a network needs it.
    values, _order = _fake_gsettings(tmp_path, monkeypatch, **{
        f"{ROOT}.{key}" if "|" in key else f"{ROOT}|{key}": value for key, value in own.items()})
    before = values.copy()
    server = ProxyServer()
    server.start(0, 2, True)
    try:
        said = [event for event, _count in server.log_q.drain(20)[1]]
        assert (events.make("proxy_replaced") in said) == paused
        assert server.replaced_proxy == paused
        assert not any("proxy.work" in str(event) for event in said)
    finally:
        server.stop()
    assert values == before


def test_half_a_proxy_is_not_left_on(tmp_path, monkeypatch):
    values, _order = _fake_gsettings(tmp_path, monkeypatch, **{f"{ROOT}|mode": "'none'"})
    linuxproxy.proxy_enable("127.0.0.1:8881")
    values[f"{ROOT}.http|host"] = "''"
    values[f"{ROOT}.http|port"] = "3128"
    linuxproxy.proxy_restore()
    assert values[f"{ROOT}|mode"] == "'none'"


# ── Launchers and language ───────────────────────────────────────────────────
def test_field_codes_inside_an_argument_are_emptied():
    assert apps.exec_args('chat --uri=%u "" --x=%%u %U') == ["chat", "--uri=", "", "--x=%u"]


def test_a_backslash_in_a_name_survives(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    for _rewrite in range(2):
        name = apps.added()[0].name if apps.added() else "A\\B"
        apps.write("a.desktop", name, None, False)
    assert apps.added()[0].name == "A\\B"


@pytest.mark.parametrize("exec_line", ["/no/such/program %U", 'app "unclosed', ""])
def test_an_app_that_cannot_start_says_so(monkeypatch, exec_line):
    said = []
    monkeypatch.setattr(apps, "_app_info", lambda _id: FakeInfo(exec_line))
    monkeypatch.setattr(apps, "_say", lambda title, text: said.append((title, text)))
    monkeypatch.setattr(apps, "running_port", lambda: 8881)
    assert apps.open_app("code.desktop", True) == 1
    assert said[0][0] == "Code was not opened" and said[0][1]


def test_going_back_to_the_systems_language(monkeypatch):
    environ = {"LANG": "en_US.UTF-8", "LANGUAGE": "de", i18n._WAS: ""}
    assert i18n.load(i18n.environment_for_others(environ)).gettext("Settings") == "Settings"

"""Problems are counted by what they are, never by how they are worded."""
from __future__ import annotations

import ast
import os
import queue
import socket
from pathlib import Path

import pytest

from helloshard import diagnostics, dns, events, networks, problems, proxy, server
from helloshard.settings import default_settings

_SOURCE = Path(__file__).resolve().parents[1] / "src" / "helloshard"


def _failure(error, host="site.test"):
    log = queue.Queue()
    proxy._log_failure(log, host, 443, error)
    return log.get()


@pytest.mark.parametrize("error, problem", [
    (dns._negative_error("a.test", "nxdomain"), problems.SITE_MISSING),
    (dns._negative_error("a.test", "noaddr"), problems.NO_ADDRESS),
    (dns._negative_error("a.test", "servfail"), problems.DNS_BROKEN),
    (dns._secure_dns_error("a.test"), problems.SECURE_DNS),
    (dns._no_network_error("a.test"), problems.NO_NETWORK),
    (dns._no_route_error("a.test", "::1"), problems.NO_ROUTE),
    (dns.PrivateAddress(-2, "private"), problems.PRIVATE),
    (dns.BlockedByDNS(-2, "blocked"), problems.BLOCKED),
    (socket.gaierror(socket.EAI_NONAME, "Name or service not known"), problems.SITE_MISSING),
    (socket.gaierror(socket.EAI_AGAIN, "Try again"), problems.DNS_FAILED),
    (OSError(111, "Connection refused"), problems.REFUSED),
    (OSError(104, "Connection reset by peer"), problems.RESET),
    (OSError(110, "Connection timed out"), problems.TIMEOUT),
    (TimeoutError("anything"), problems.TIMEOUT),
    (OSError(101, "Network is unreachable"), problems.NO_ROUTE),
    (OSError(113, "No route to host"), problems.NO_ROUTE),
    (OSError("No reachable address"), problems.UNREACHABLE)])
def test_a_failure_keeps_its_meaning_in_any_wording(error, problem):
    assert problems.of(error) == _failure(error).problem == problem
    assert problem in problems.ALL


def test_a_site_name_cannot_pass_for_a_problem():
    # The words of one problem in a site's name, with another behind it.
    event = _failure(OSError(111, "refused"), host="NXDOMAIN-timed out.test")
    assert event.problem == problems.REFUSED


def test_an_event_is_still_a_plain_pair():
    event = events.make("loop")
    level, text = event
    assert (level, text) == event == ("WARNING", "Refused a request to HelloShard's own port (loop).")
    assert event.problem == problems.LOOP and event.site is None


def test_every_message_in_the_code_comes_from_the_table():
    """Text of its own could be neither counted, translated nor given a menu.
    Only internal details, which few people ever see, are plain pairs."""
    used = {"connect", "request"} | {name for name in events._FAILURES.values()} | {"failed"}
    for path in _SOURCE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and node.value in events.MESSAGES:
                used.add(node.value)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "put" and node.args
                    and isinstance(node.args[0], ast.Tuple)):
                assert node.args[0].elts[0].value == "DEBUG", f"{path.name}:{node.lineno}"
    assert used == set(events.MESSAGES), "messages nobody sends"


def test_every_warning_says_which_problem_it_is():
    for kind, message in events.MESSAGES.items():
        if message.level in ("WARNING", "ERROR"):
            assert message.problem != problems.OTHER or message.detail == events._FAILED, kind


# ── Copy diagnostics ─────────────────────────────────────────────────────────
@pytest.fixture
def place(monkeypatch):
    where = ["02:00:00:00:00:01", "wlan0 A me"]
    monkeypatch.setattr(networks, "current", lambda: where[0])
    monkeypatch.setattr(networks, "links", lambda: tuple(filter(None, where[1:])))
    return where


def _report(app):
    return diagnostics.report(default_settings(), False, True, 5, {}, "GTK 4",
                              health=app.health())


def test_only_real_network_changes_count(place):
    app = server.ProxyServer()
    app.network_changed()                           # some smaller change
    assert "Network changes: 0\n" in _report(app)
    place[:] = "", ""                               # offline and back
    app.network_changed()
    assert "Network: none\n" not in _report(app)    # what it last was
    place[:] = "02:00:00:00:00:01", "wlan0 A another"
    app.network_changed(resumed=True)
    report = _report(app)
    assert "Network changes: 0\n" in report and "Wakes from sleep: 1\n" in report
    place[:] = "", "wlan0 B me"                     # another, its router not visible yet
    app.network_changed()
    assert "Network: router not identified\n" in _report(app)
    place[0] = "02:00:00:00:00:02"
    app.network_changed()
    report = _report(app)
    assert "Network changes: 1, last under a minute ago\n" in report
    assert "Network: router identified\n" in report


HOME, PHONE = "02:00:00:00:00:01", "02:00:00:00:00:02"


@pytest.mark.parametrize("steps, changes", [
    # Awake again: IPv6 is back before IPv4, and the router is not known yet.
    ([("",), ("", "eth0 v6"), ("", "eth0 v4", "eth0 v6"), (HOME, "eth0 v4", "eth0 v6")], 0),
    # From the cable to Wi-Fi of the same router, seen a moment later.
    ([("", "wlan0 v4"), (HOME, "wlan0 v4", "wlan0 v6")], 0),
    # To a phone's hotspot, whose IPv6 arrives while the cable's is still there.
    ([("", "wlan0 v4", "eth0 v6"), ("", "wlan0 v4", "wlan0 v6"),
      (PHONE, "wlan0 v4", "wlan0 v6")], 1),
    ([(PHONE, "wlan0 v4"), (HOME, "eth0 v4")], 2),
    # A VPN has no router, and may leave IPv6 alone.
    ([("tun0", "tun0 v4", "eth0 v6"), (HOME, "eth0 v4", "eth0 v6")], 2),
    # Nothing ever names the router, so its address has to do.
    ([("", "wlan0 v4")], 1),
    # A network with IPv6 only.
    ([("", "wlan0 v6")], 1)])
def test_one_network_is_not_taken_for_several(place, steps, changes):
    place[:] = HOME, "eth0 v4", "eth0 v6"
    app = server.ProxyServer()
    for step in steps:
        place[:] = step
        app.network_changed()
        app.network_changed()       # the desktop repeats itself
    assert app.health()["changes"] == changes == app.health()["changes"]


def test_the_report_names_no_network(place):
    app = server.ProxyServer()
    place[:] = "02:00:00:00:00:02", "secret0 010200C0 192.0.2.4"
    app.network_changed()
    report = _report(app)
    for private in ("02:00", "secret0", "010200C0", "192.0.2.4"):
        assert private not in report


def test_lookups_are_counted_for_the_report(place):
    dns.clear_caches()
    answered, failed = dns.secure_dns_counts()
    for ok in (True, False, False):
        dns._note_doh(ok)
    assert (f"Secure DNS lookups: {answered + 1} answered, {failed + 2} failed, "
            "the last 2 in a row\n") in _report(server.ProxyServer())
    dns.clear_caches()


@pytest.mark.parametrize("seconds, text", [
    (5, "under a minute"), (61, "1 min"), (3600, "1 h 0 min"), (90000, "1 d 1 h")])
def test_lengths_of_time(seconds, text):
    assert diagnostics._span(seconds) == text


def test_resources_are_those_of_this_process():
    memory, threads, files = diagnostics._resources().split(", ")
    assert int(memory.split()[0]) > 5 and int(threads.split()[0]) >= 1
    assert int(files.split()[0]) <= len(os.listdir("/proc/self/fd")) + 5

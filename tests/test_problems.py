"""Problems are counted by what they are, never by how they are worded."""
from __future__ import annotations

import ast
import os
import queue
import socket
from pathlib import Path

import pytest

from helloshard import (
    diagnostics, dns, dns_message, dns_rules, dns_secure, dns_state, events, networks, problems,
    proxy, routes, server)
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
    (dns_rules.PrivateAddress(-2, "private"), problems.PRIVATE),
    (dns_rules.BlockedByDNS(-2, "blocked"), problems.BLOCKED),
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
    dns_state.clear_caches()
    answered, failed = dns_state.secure_dns_counts()
    for ok in (True, False, False):
        dns_state.note_doh(ok)
    assert (f"Secure DNS lookups: {answered + 1} answered, {failed + 2} failed, "
            "the last 2 in a row\n") in _report(server.ProxyServer())
    dns_state.clear_caches()


@pytest.mark.parametrize("seconds, text", [
    (5, "under a minute"), (61, "1 min"), (3600, "1 h 0 min"), (90000, "1 d 1 h")])
def test_lengths_of_time(seconds, text):
    assert diagnostics._span(seconds) == text


def test_resources_are_those_of_this_process():
    usage = diagnostics.Usage()
    now, most = usage.lines()
    memory, threads, files = now.removeprefix("Resources: ").split(", ")
    assert int(memory.split()[0]) > 5 and int(threads.split()[0]) >= 1
    assert int(files.split()[0]) <= len(os.listdir("/proc/self/fd")) + 5
    assert most.startswith("Resources at most: ")


def _process(monkeypatch, tmp_path, **sizes):
    """This process seems to use `sizes`, in MB, as Linux reports them."""
    status = tmp_path / "status"
    status.write_text("Name:\tpython3\n" + "".join(
        f"{name}:\t{round(size * 1024):8} kB\n" for name, size in sizes.items()) + "Threads:\t7\n")
    monkeypatch.setattr(diagnostics, "Path", lambda _path: status)


def test_memory_that_was_swapped_out_still_counts(monkeypatch, tmp_path):
    """Or a report would show less memory just because it was moved to the disk."""
    _process(monkeypatch, tmp_path, VmHWM=310, VmRSS=296, VmSwap=0)
    usage = diagnostics.Usage()
    assert usage.lines()[0].startswith("Resources: 296 MB memory, 7 threads, ")
    assert usage.lines()[1].startswith("Resources at most: 310 MB memory, 7 threads, ")
    _process(monkeypatch, tmp_path, VmHWM=310, VmRSS=296, VmSwap=55)
    assert usage.lines()[0].startswith("Resources: 351 MB memory (55 MB of it in swap), 7 threads, ")
    assert usage.lines()[1].startswith("Resources at most: 351 MB memory, 7 threads, ")
    _process(monkeypatch, tmp_path, VmHWM=310, VmRSS=200, VmSwap=60)
    assert usage.lines()[0].startswith("Resources: 260 MB memory (60 MB of it in swap), ")
    assert usage.lines()[1].startswith("Resources at most: 351 MB memory, ")      # seen before


def test_memory_in_swap_at_the_start(monkeypatch, tmp_path):
    now = [1000.0]
    monkeypatch.setattr(diagnostics.time, "monotonic", lambda: now[0])
    usage = diagnostics.Usage()
    now[0] += usage.EARLY
    _process(monkeypatch, tmp_path, VmHWM=110, VmRSS=90, VmSwap=20)
    usage.sample(5)
    _process(monkeypatch, tmp_path, VmHWM=110, VmRSS=100, VmSwap=0)
    assert usage.lines()[2].startswith(
        "Resources 10 min after launch: 110 MB memory (20 MB of it in swap), 7 threads, ")


@pytest.mark.parametrize("sizes, shown", [
    ({"VmSwap": 0.9}, "100 MB memory, "),           # less than the report can show
    ({}, "100 MB memory, "),                        # a system that does not say
])
def test_no_word_about_swap_without_any(monkeypatch, tmp_path, sizes, shown):
    _process(monkeypatch, tmp_path, VmHWM=100, VmRSS=100, **sizes)
    assert diagnostics.Usage().lines()[0].startswith(f"Resources: {shown}")


def test_resources_show_the_peak_and_the_start(monkeypatch):
    clock, found = [0.0], [(200, 0, 210, 20, 50)]
    monkeypatch.setattr(diagnostics.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(diagnostics, "_measure", lambda: found[0])
    usage = diagnostics.Usage()

    def at(seconds, *measured):
        clock[0], found[0] = seconds, measured
        usage.sample(33)

    at(5, 220, 0, 230, 300, 400)
    at(5.2, 220, 0, 230, 999, 999)           # looked a moment ago
    assert len(usage.lines()) == 2          # too soon to say how it began
    at(600, 240, 0, 250, 40, 90)
    at(9000, 260, 0, 280, 30, 70)
    assert usage.lines() == [
        "Resources: 260 MB memory, 30 threads, 70 open files",
        "Resources at most: 280 MB memory, 999 threads, 999 open files",
        "Resources 10 min after launch: 240 MB memory, 40 threads, 90 open files, "
        "33 active connections"]
    found[0] = None
    usage.sample()
    assert usage.lines() == ["Resources: unknown"]


def test_running_time_tells_awake_from_asleep(place, monkeypatch):
    app = server.ProxyServer()
    health = app.health()
    monkeypatch.setattr(app, "health", lambda: health)
    health.update(running=23 * 60, asleep=9 * 3600 + 34 * 60)
    assert "Running for: 23 min awake, 9 h 34 min asleep\n" in _report(app)
    health["asleep"] = 2
    assert "Running for: 23 min awake\n" in _report(app)


@pytest.mark.parametrize("rows, shown, full", [
    (0, "0", "No"), (1, "1", "No"), (1847, "1,847", "No"),
    (1999, "1,999", "No"), (2000, "2,000", "Yes"),
])
def test_diagnostics_show_current_activity_capacity(rows, shown, full):
    report = diagnostics.report(default_settings(), False, False, 12345, {}, "GTK 4",
                                activity_rows=rows)
    assert f"Activity rows: {shown} / 2,000" in report.splitlines()
    assert f"Activity capacity reached: {full}" in report.splitlines()


def test_problems_say_when_they_last_happened():
    report = diagnostics.report(
        default_settings(), True, True, 1,
        {problems.NO_NETWORK: 99, problems.TIMEOUT: 1, "secret.test": 2, "other": 1}, "GTK 4",
        ages={problems.NO_NETWORK: 130, "secret.test": 5, "other": 7200})
    assert report.endswith("Problems: connection timeout ×1, no network ×99 (last 2 min ago), "
                           "other ×3 (last under a minute ago)")


def test_problems_say_how_many_sites_but_not_which(monkeypatch):
    one, several, many = diagnostics.Sites(), diagnostics.Sites(), diagnostics.Sites()
    one.add("Video.secret.test", 300)
    one.add("video.secret.test.", 9)
    several.add("a.secret.test", 5)
    several.add("b.secret.test", 40)
    monkeypatch.setattr(diagnostics.Sites, "MOST", 2)
    for name, count in ("a", 1), ("b", 2), ("c", 99), ("a", 3):
        many.add(name, count)
    report = diagnostics.report(
        default_settings(), True, True, 1,
        {problems.NO_METHOD: 309, problems.TIMEOUT: 45, problems.REFUSED: 105, "secret.test": 1},
        "GTK 4", ages={problems.NO_METHOD: 130},
        sites={problems.NO_METHOD: one, problems.TIMEOUT: several, problems.REFUSED: many,
               "secret.test": one})
    assert report.endswith(
        "Problems: connection refused ×105 (over 2 sites), "
        "connection timeout ×45 (2 sites, one of them ×40), "
        "no method worked ×309 (1 site; last 2 min ago), other ×1")
    assert "secret" not in report and "secret" not in repr(vars(one))


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(dns.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(dns_state, "recovery", dns_state._Recovery())
    monkeypatch.setattr(dns_state, "_doh_times", type(dns_state._doh_times)(maxlen=500))
    monkeypatch.setattr(dns_state, "_doh_slowest", 0.0)
    return now


def test_answer_times(place, clock):
    assert "Secure DNS answer time: not measured\n" in _report(server.ProxyServer())
    for milliseconds in [40] * 18 + [120, 2500]:
        dns_state.note_doh(True, clock[0] - milliseconds / 1000)
    dns_state.note_doh(False, clock[0] - 9)      # a failure is no answer
    assert ("Secure DNS answer time: typically 40 ms, 19 of 20 within 2.5 s, slowest 2.5 s\n"
            in _report(server.ProxyServer()))


def _asks(monkeypatch, clock, reply, offline=False, takes=0.0):
    def get(*_args, **_kwargs):
        clock[0] += takes
        if reply is None:
            raise OSError("no answer")
        return 200, b"x" * 12
    monkeypatch.setattr(dns_secure, "_fragmented_https_get", get)
    monkeypatch.setattr(dns_message, "parse_response",
                        lambda *_args: (dns_message.OK, ("192.0.2.1", 60)))
    monkeypatch.setattr(routes, "offline", lambda: offline)
    monkeypatch.setattr(routes, "skip_unroutable", lambda _host: False)
    return dns_secure.doh_lookup("a.test", "A", dns_message.TYPE_A, server.ActivityBuffer())


def test_recovery_is_timed_from_the_first_lookup_with_a_network(place, clock, monkeypatch):
    app = server.ProxyServer()
    _asks(monkeypatch, clock, True)
    assert dns_state.secure_dns_times()["recovery"][0] == 0       # nothing had changed
    dns_state.expect_recovery()
    clock[0] += 500                                         # nobody looks anything up
    _asks(monkeypatch, clock, None, offline=True)
    clock[0] += 60                                          # the cable is still out
    _asks(monkeypatch, clock, None)                         # connected, but no answer yet
    clock[0] += 2
    assert ("Secure DNS back after a wake or network change: never, waiting for 2.0 s now\n"
            in _report(app))
    dns_state.expect_recovery()                                   # and another change
    _asks(monkeypatch, clock, True, takes=0.5)
    assert dns_state.secure_dns_times()["recovery"] == (1, 2.5, 2.5, None)
    _asks(monkeypatch, clock, True, takes=0.5)
    assert ("Secure DNS back after a wake or network change: 1 time, last 2.5 s, slowest 2.5 s\n"
            in _report(app))
    dns_state.expect_recovery()
    _asks(monkeypatch, clock, True, takes=0.25)
    assert dns_state.secure_dns_times()["recovery"] == (2, 0.25, 2.5, None)


def test_starting_the_proxy_is_no_recovery(place, clock, monkeypatch):
    dns_state.expect_recovery()
    dns_state.forget_recovery()
    _asks(monkeypatch, clock, True)
    assert dns_state.secure_dns_times()["recovery"][0] == 0


def _recoveries(monkeypatch, clock):
    before = dns_state.secure_dns_times()["recovery"][0]
    _asks(monkeypatch, clock, True)
    return dns_state.secure_dns_times()["recovery"][0] - before


def test_only_a_wake_or_a_network_change_needs_recovery(place, clock, monkeypatch):
    asleep = [0.0]
    monkeypatch.setattr(networks, "suspended_seconds", lambda: asleep[0])
    monkeypatch.setattr(dns_state, "_sleep_offset", 0.0)
    app = server.ProxyServer()

    def signal(*now):
        place[:] = now
        dns_state.clear_caches()
        app.network_changed()
        return _recoveries(monkeypatch, clock)

    app._sign_in_over("ended")                              # after a Wi-Fi sign-in
    assert _recoveries(monkeypatch, clock) == 0
    assert signal(HOME, "eth0 v4") == 0                     # another way to the same router
    assert signal(PHONE, "wlan0 v4") == 1
    assert signal(PHONE, "wlan0 v4") == 0                   # some smaller change
    assert signal(HOME, "eth0 v4") == 1
    place[:] = "", ""                                       # unplugged
    app.network_changed()
    assert signal(HOME, "eth0 v4") == 1                     # and back
    assert signal("", "wlan0 v4") == 1                      # another, not named yet
    assert signal("", "wlan0 v4") == 0
    assert signal(PHONE, "wlan0 v4") == 0                   # only its name is new
    asleep[0] = 3600.0
    dns_state.clear_caches(resume_only=True)
    assert _recoveries(monkeypatch, clock) == 1
    dns_state.clear_caches(resume_only=True)
    assert _recoveries(monkeypatch, clock) == 0


def test_an_abandoned_lookup_is_no_recovery(place, clock):
    dns_state.expect_recovery()
    dns_state.recovery.asked(clock[0])
    token = dns_state.lookup_network.set(dns_state.network - 1)
    try:
        dns_state.note_doh(True, clock[0])
    finally:
        dns_state.lookup_network.reset(token)
    assert dns_state.secure_dns_times()["recovery"][0] == 0


def test_the_most_connections_at_once():
    conns = server._Connections()
    clients = [object() for _ in range(3)]
    for client in clients:
        conns.opened(client, [])
    for client in clients:
        conns.finished(client)
    conns.opened(clients[0], [])
    assert (conns.active, conns.most, conns.total) == (1, 3, 4)

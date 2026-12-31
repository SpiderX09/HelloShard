"""Signing in to a network that blocks secure DNS until then."""
import http.client
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import helloshard.server as server_module
from helloshard import dns_message, dns_rules, dns_secure, dns_state, signin
from helloshard.server import ProxyServer

# Networks are told apart by their router's hardware address.
HOTEL, HOME, AIRPORT = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"


def run(works, expected=True, limit=5.0):
    outcomes, done = [], threading.Event()

    def finished(outcome):
        outcomes.append(outcome)
        done.set()

    sign_in = signin.SignIn(works, finished, expected, limit=limit, every=0.02)
    sign_in.start()
    return sign_in, outcomes, done


def test_ends_once_secure_dns_answers():
    answers = iter([False, False, True])
    sign_in, outcomes, done = run(lambda: next(answers))
    assert sign_in.active
    assert done.wait(5)
    assert outcomes == [signin.ONLINE] and not sign_in.active
    sign_in.end()
    assert outcomes == [signin.ONLINE]


def test_never_lasts_beyond_its_limit():
    for works in (lambda: False, lambda: True):
        _sign_in, outcomes, done = run(works, limit=0.2)
        assert done.wait(5)
        assert outcomes == [signin.TIMED_OUT]


def test_ends_at_once_where_there_is_nothing_to_sign_in_to():
    _sign_in, outcomes, done = run(lambda: True, expected=False)
    assert done.wait(5)
    assert outcomes == [signin.ONLINE]


def test_secure_dns_open_before_the_sign_in_does_not_end_it():
    sign_in, outcomes, _done = run(lambda: True)
    time.sleep(0.2)
    assert sign_in.active and not outcomes
    sign_in.end()
    assert outcomes == [signin.ENDED]


@pytest.mark.parametrize("outcome, works", [
    (dns_message.OK, True), (dns_message.NXDOMAIN, True), (dns_message.TRANSPORT_FAIL, False)])
def test_check_of_secure_dns(monkeypatch, outcome, works):
    dns_state.clear_caches()
    monkeypatch.setattr(dns_secure, "doh_lookup", lambda *a, **k: (outcome, None))
    assert dns_secure.secure_dns_works() is works
    assert dns_state.secure_dns_failures() == 0


@pytest.fixture
def hotel(monkeypatch):
    """A session on a network whose own DNS sends every name to its sign-in
    page, and where secure DNS works once `online` is set."""
    class Portal(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"Welcome to the hotel"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    online, place = threading.Event(), [HOTEL]
    system_lookups = []
    real = socket.getaddrinfo

    def network_dns(host, port, *args, **kwargs):
        if host.endswith(".test"):
            system_lookups.append(host)
            host = "127.0.0.1"
        return real(host, port, *args, **kwargs)

    def secure(*args, **kwargs):
        if online.is_set():
            return dns_message.NXDOMAIN, 60
        return dns_message.TRANSPORT_FAIL, None

    monkeypatch.setattr(socket, "getaddrinfo", network_dns)
    monkeypatch.setattr(dns_secure, "doh_lookup", secure)
    monkeypatch.setattr(dns_rules, "_LOOPBACK", ())       # the portal is on this computer
    monkeypatch.setattr(dns_rules, "_is_this_computer", lambda ip: False)
    monkeypatch.setattr(signin, "CHECK_EVERY", 0.05)
    monkeypatch.setattr(server_module, "proxy_enable", lambda addr, skip=(): None)
    monkeypatch.setattr(server_module, "proxy_restore", lambda: "restored")
    monkeypatch.setattr(server_module.networks, "current", lambda: place[0])
    monkeypatch.setattr(server_module.networks, "link", lambda: "wlan0 router me")
    with ThreadingHTTPServer(("127.0.0.1", 0), Portal) as portal:
        threading.Thread(target=portal.serve_forever, daemon=True).start()
        server = ProxyServer()
        server.start(0, 2, True)

        def get():
            link = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
            link.request("GET", f"http://portal.test:{portal.server_port}/")
            reply = link.getresponse()
            result = reply.status, reply.read()
            link.close()
            return result

        try:
            yield server, get, online, place, system_lookups
        finally:
            server.stop()
            portal.shutdown()
            dns_state.clear_caches()


def wait_until_over(server):
    deadline = time.monotonic() + 5
    while server.signing_in and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not server.signing_in


def test_sign_in_page_opens_only_while_signing_in(hotel):
    server, get, online, _place, system_lookups = hotel
    assert get()[0] == 502
    assert not system_lookups, "ordinary DNS must not be used unasked"
    server.begin_sign_in()
    assert get() == (200, b"Welcome to the hotel")
    online.set()
    wait_until_over(server)
    assert server.signed_in
    before = len(system_lookups)
    assert get()[0] == 502                  # secure DNS decides again
    assert len(system_lookups) == before
    assert ("INFO", "You are online. Secure DNS is back on.") in [
        event for event, _count in server.log_q.drain(100)[1]]


def test_another_network_ends_the_sign_in(hotel):
    server, get, _online, place, _lookups = hotel
    server.begin_sign_in()
    server.network_changed()
    place[0] = ""                           # between two networks
    server.network_changed()
    assert server.signing_in
    place[0] = HOME
    server.network_changed()
    assert not server.signing_in and not server.signed_in
    assert get()[0] == 502


def test_a_finished_sign_in_counts_only_for_its_network(hotel):
    server, _get, online, place, _lookups = hotel
    server.begin_sign_in()
    online.set()
    wait_until_over(server)
    server.network_changed()
    assert server.signed_in
    place[0] = AIRPORT
    server.network_changed()
    assert not server.signed_in


def test_a_router_that_shows_up_late_is_the_same_network(hotel):
    server, _get, _online, place, _lookups = hotel
    place[0] = ""
    server.begin_sign_in()
    place[0] = HOTEL
    server.network_changed()
    assert server.signing_in


def test_stop_ends_the_sign_in_and_the_next_session_is_secure(hotel):
    server, get, _online, _place, system_lookups = hotel
    server.begin_sign_in()
    server.stop()
    assert not server.signing_in
    server.begin_sign_in()                  # no session, nothing to do
    assert not server.signing_in
    server.start(0, 2, True)
    assert get()[0] == 502
    assert not system_lookups


def test_a_connection_opened_early_uses_secure_dns_afterwards(hotel):
    """Browsers open spare connections before they have anything to ask."""
    server, _get, _online, _place, system_lookups = hotel
    server.begin_sign_in()
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as spare:
        deadline = time.monotonic() + 5
        while server.connections[0] < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        server.end_sign_in()
        spare.sendall(b"GET http://portal.test/ HTTP/1.1\r\nHost: portal.test\r\n\r\n")
        assert b" 502 " in spare.recv(1024)
    assert not system_lookups


@pytest.mark.parametrize("seconds, outcome", [(5, signin.ENDED), (601, signin.TIMED_OUT)])
def test_wake_before_desktop_notification(hotel, monkeypatch, seconds, outcome):
    server, get, _online, _place, lookups = hotel
    clock = signin._boottime
    server.begin_sign_in()
    assert get()[0] == 200
    lookups.clear()
    # Only BOOTTIME advances during suspend. The first request after wake
    # can beat both the GUI tick and the background DNS probe.
    monkeypatch.setattr(signin, "_boottime", lambda: clock() + seconds)
    assert get()[0] == 502
    assert not lookups and server._sign_in.outcome == outcome
    server.begin_sign_in()                 # fresh permission still works
    assert get()[0] == 200


def test_deadline_during_slow_probe(hotel, monkeypatch):
    server, get, _online, _place, lookups = hotel
    started, release = threading.Event(), threading.Event()

    def probe(url):
        started.set()
        release.wait(5)
        return True

    monkeypatch.setattr(server_module, "secure_dns_works", probe)
    monkeypatch.setattr(signin, "_boottime", lambda: 100)
    server.begin_sign_in(expected=False)
    try:
        assert started.wait(5)
        monkeypatch.setattr(signin, "_boottime", lambda: 100 + signin.LIMIT)
        assert get()[0] == 502
        assert not lookups and server._sign_in.outcome == signin.TIMED_OUT
    finally:
        release.set()


def test_router_change_before_desktop_notification(hotel):
    server, get, _online, place, lookups = hotel
    place[0] = ""
    server.begin_sign_in()
    place[0] = HOTEL
    assert get()[0] == 200
    lookups.clear()
    place[0] = ""
    assert get()[0] == 502 and not lookups
    place[0] = HOTEL
    assert get()[0] == 200
    lookups.clear()
    place[0] = AIRPORT
    assert get()[0] == 502
    assert not lookups and not server.signing_in


def test_automatic_retry_after_sign_in_uses_secure_dns(hotel, monkeypatch):
    from helloshard import proxy, shaping

    server, _get, _online, _place, lookups = hotel
    results = []

    def retry(client, remote, host, port, frag, log, early, connect, *args):
        server.end_sign_in()
        try:
            connect(1)
        except OSError:
            results.append("secure DNS unavailable")
        return (None,) * 5

    monkeypatch.setattr(proxy, "_automatic", retry)
    server.begin_sign_in()
    with socket.create_server(("127.0.0.1", 0)) as listener:
        client, peer = socket.socketpair()
        with client, peer:
            peer.sendall(b"CONNECT portal.test:%d HTTP/1.1\r\n\r\n" % listener.getsockname()[1])
            proxy.handle_client(client, True, 2, server.log_q, shape=shaping.AUTO,
                                network_dns=server._network_dns_allowed)
    assert results == ["secure DNS unavailable"]
    assert lookups == ["portal.test"]  # only the initial connection


@pytest.mark.parametrize("before, after, allowed", [
    (("", "wlan0 A me"), ("", "wlan0 A me"), True),
    (("", "wlan0 A me"), ("aa:aa", "wlan0 A me"), True),       # its router showed up late
    (("", "wlan0 A me"), ("bb:bb", "wlan0 B me"), False),
    (("", "wlan0 A me"), ("", "wlan0 A another"), False),
    (("", "wlan0 A me"), ("", ""), False),
    (("", ""), ("aa:aa", "wlan0 A me"), False),
    (("wwan0", "wwan0 0 me"), ("wwan0", "wwan0 0 another"), False),
    (("aa:aa", "wlan0 A me"), ("aa:aa", "wlan0 A another"), True),
    (("aa:aa", "wlan0 A me"), ("bb:bb", "wlan0 A me"), False)])
@pytest.mark.parametrize("told", [False, True])
def test_permission_never_moves_to_another_network(hotel, monkeypatch, before, after, allowed, told):
    server, get, _online, place, lookups = hotel
    link = [before[1]]
    monkeypatch.setattr(server_module.networks, "link", lambda: link[0])
    place[0] = before[0]
    server.begin_sign_in()
    place[0], link[0] = after
    if told:                                # or a request beats the desktop's word
        server.network_changed()
    assert get()[0] == (200 if allowed else 502)
    assert bool(lookups) == server.signing_in == allowed
    if not allowed:                         # going back does not revive it
        place[0], link[0] = before
        assert get()[0] == 502 and not lookups

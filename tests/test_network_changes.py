"""Recovery across DNS and routing changes without using public resolvers."""
from concurrent.futures import ThreadPoolExecutor
import queue
import socket
import threading
import time

import pytest

from helloshard import (dns, dns_message, dns_plain, dns_rules, dns_secure, dns_state,
                        proxy, routes)


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    dns_state.clear_caches()
    monkeypatch.setattr(routes, "skip_unroutable", lambda _: False)
    # Some computers really have one of the made-up addresses used here.
    monkeypatch.setattr(dns_rules, "_is_this_computer", lambda _: False)
    yield
    dns_state.clear_caches()


def test_switch_changes_new_connections_and_keeps_existing_stream(monkeypatch):
    address = "127.0.0.1"

    def answer(*args, **kwargs):
        return dns_message.OK, ((address,), 600)

    monkeypatch.setattr(dns_secure, "doh_lookup", answer)
    with socket.create_server((address, 0)) as first:
        port = first.getsockname()[1]

        def connect():
            return proxy.connect_remote("switch.test", port, True, queue.Queue(),
                                        private_ok=True)

        with connect() as old, first.accept()[0] as peer:
            address = "127.0.0.2"
            with socket.create_server((address, port)) as second:
                dns_state.clear_caches()
                with connect() as new:
                    assert new.getpeername() == second.getsockname()
                old.sendall(b"ok")
                peer.settimeout(2)
                assert peer.recv(2) == b"ok"


@pytest.mark.parametrize("late_answer", [
    (dns_message.OK, (("192.0.2.1",), 600)),
    (dns_message.NXDOMAIN, 600),
    (dns_message.TRANSPORT_FAIL, None),
])
def test_late_response_cannot_poison_new_network(monkeypatch, late_answer):
    started = threading.Event()
    release = threading.Event()

    def answer(*args, **kwargs):
        if not started.is_set():
            started.set()
            assert release.wait(5)
            dns_state.doh_mark("resolver", False)
            dns_state.note_doh(False)
            return late_answer
        return dns_message.OK, (("192.0.2.2",), 600)

    monkeypatch.setattr(dns_secure, "doh_lookup", answer)

    def resolve():
        return dns.resolve_doh("switch.test", True, queue.Queue())

    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(resolve)
        try:
            assert started.wait(2)
            dns_state.clear_caches()
            assert pool.submit(resolve).result(timeout=2) == "192.0.2.2"
        finally:
            release.set()
        assert first.result(timeout=2) == resolve() == "192.0.2.2"
    assert not dns_state.doh_demoted("resolver")
    assert dns_state.secure_dns_failures() == 0


@pytest.mark.parametrize("signals", [1, 3, 6])
def test_a_lookup_outlasts_a_burst_of_network_signals(monkeypatch, signals):
    """After a wake the desktop reports several changes within a second."""
    left = [signals]

    def answer(*args, **kwargs):
        if left[0]:
            left[0] -= 1
            dns_state.clear_caches()
            return dns_message.TRANSPORT_FAIL, None
        return dns_message.OK, (("192.0.2.1",), 600)

    monkeypatch.setattr(dns_secure, "doh_lookup", answer)
    assert dns.resolve_doh("switch.test", True, queue.Queue()) == "192.0.2.1"


def _stuck_at_first(monkeypatch):
    """Lookups on the first network get no answer until the test is over."""
    release, asked = threading.Event(), threading.Event()
    first = dns_state.network

    def answer(*args, **kwargs):
        if dns_state.lookup_network.get() == first:
            asked.set()
            release.wait(10)
            return dns_message.TRANSPORT_FAIL, None
        return dns_message.OK, (("192.0.2.1",), 600)

    monkeypatch.setattr(dns_secure, "doh_lookup", answer)
    return release, asked


def test_a_stuck_lookup_does_not_hold_up_the_new_network(monkeypatch):
    release, asked = _stuck_at_first(monkeypatch)

    def resolve():
        return dns.resolve_doh("stuck.test", True, queue.Queue())

    with ThreadPoolExecutor(3) as pool:
        waiting = [pool.submit(resolve) for _ in range(3)]
        try:
            assert asked.wait(2)
            dns_state.clear_caches()
            assert [w.result(timeout=2) for w in waiting] == ["192.0.2.1"] * 3
        finally:
            release.set()


def test_an_abandoned_lookup_does_not_go_on_to_ordinary_dns(monkeypatch):
    release, asked = _stuck_at_first(monkeypatch)
    ordinary, ended = [], threading.Event()
    monkeypatch.setattr(dns_plain, "resolve_via_public_udp",
                        lambda host, *_args, **_kwargs: ordinary.append(host))
    real = dns._resolve_name

    def resolve_name(*args, **kwargs):
        try:
            return real(*args, **kwargs)
        finally:
            if asked.is_set() and release.is_set():
                ended.set()

    monkeypatch.setattr(dns, "_resolve_name", resolve_name)
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(dns.resolve_doh, "stuck.test", True, queue.Queue(),
                              allow_fallback=True)
        assert asked.wait(2)
        dns_state.clear_caches()
        assert waiting.result(timeout=2) == "192.0.2.1"
        release.set()
        assert ended.wait(2)
    assert ordinary == []


def test_a_network_that_took_long_to_answer_still_gets_its_turn(monkeypatch):
    """The desktop's last signal can come after more than a lookup's time."""
    monkeypatch.setattr(dns, "RESOLVE_BUDGET", 0.3)
    asked = queue.Queue()
    release = threading.Event()
    ready = threading.Event()

    def answer(*args, **kwargs):
        if ready.is_set():
            return dns_message.OK, (("192.0.2.1",), 600)
        asked.put(1)
        release.wait(10)
        return dns_message.TRANSPORT_FAIL, None

    monkeypatch.setattr(dns_secure, "doh_lookup", answer)
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(dns.resolve_doh, "slow.test", True, queue.Queue())
        try:
            asked.get(timeout=2)
            dns_state.clear_caches()
            asked.get(timeout=2)
            time.sleep(0.4)
            ready.set()
            dns_state.clear_caches()
            assert waiting.result(timeout=2) == "192.0.2.1"
        finally:
            release.set()


def test_network_flapping_has_bounded_retries(monkeypatch):
    attempts = []
    monkeypatch.setattr(dns, "RESOLVE_BUDGET", 0.5)

    def answer(*args, **kwargs):
        attempts.append(1)
        dns_state.clear_caches()
        return dns_message.OK, (("192.0.2.1",), 600)

    monkeypatch.setattr(dns_secure, "doh_lookup", answer)
    began = time.monotonic()
    with pytest.raises(socket.gaierror) as error:
        dns.resolve_doh("switch.test", True, queue.Queue())
    assert error.value.errno == socket.EAI_AGAIN
    assert time.monotonic() - began < 2
    assert 2 < len(attempts) < 20           # without spinning


def test_route_probe_refreshes_after_network_change(monkeypatch):
    class Probe:
        source = "::"

        def connect(self, address):
            pass

        def getsockname(self):
            return (self.source, 0)

        def close(self):
            pass

    monkeypatch.setattr(socket, "socket", lambda *args: Probe())
    assert not dns.ipv6_available()
    Probe.source = "2001:db8::1"
    assert not dns.ipv6_available()
    dns_state.clear_caches()
    assert dns.ipv6_available()


def test_wake_before_window_tick(monkeypatch):
    from helloshard import networks

    offset = [0]
    monkeypatch.setattr(networks, "suspended_seconds", lambda: offset[0])
    dns_state.clear_caches()
    replies = iter(["192.0.2.1", "192.0.2.2"])

    def answer(*args, **kwargs):
        return dns_message.OK, ((next(replies),), 600)

    monkeypatch.setattr(dns_secure, "doh_lookup", answer)
    assert dns.resolve_doh("wake.test", True, queue.Queue()) == "192.0.2.1"
    dns_state.neg_cache_put("missing.test", "nxdomain", 60)
    dns_state.note_doh(False)
    offset[0] += 60
    assert dns.resolve_doh("wake.test", True, queue.Queue()) == "192.0.2.2"
    assert dns_state.neg_cache_get("missing.test") is None
    assert dns_state.secure_dns_failures() == 0
    dns_state.clear_caches(resume_only=True)   # delayed UI tick must keep the fresh answer
    assert dns.resolve_doh("wake.test", True, queue.Queue()) == "192.0.2.2"


@pytest.mark.parametrize("failed", [False, True])
def test_lookup_spanning_sleep_is_retried(monkeypatch, failed):
    from helloshard import networks

    offset = [0]
    monkeypatch.setattr(networks, "suspended_seconds", lambda: offset[0])
    dns_state.clear_caches()

    def answer(*args, **kwargs):
        if not offset[0]:
            offset[0] = 30
            if failed:
                return dns_message.TRANSPORT_FAIL, None
            return dns_message.OK, (("192.0.2.1",), 600)
        return dns_message.OK, (("192.0.2.2",), 600)

    monkeypatch.setattr(dns_secure, "doh_lookup", answer)
    assert dns.resolve_doh("wake.test", True, queue.Queue()) == "192.0.2.2"
    assert dns_state.secure_dns_failures() == 0


@pytest.mark.parametrize("minutes", [1, 20, 60])
def test_the_one_working_server_is_found_soon_after_an_outage(monkeypatch, minutes):
    """The network blocks every server but one, and then the internet is away
    for a while. A lookup has time for only a few servers."""
    class Clock:
        now = 1000.0

        def __getattr__(self, name):
            return getattr(time, name)

        def monotonic(self):
            return self.now

    clock, online = Clock(), [True]

    def get(host, path, timeout, **kwargs):
        if not online[0] or host != "185.222.222.222":
            clock.now += timeout
            raise TimeoutError
        return 200, b"x" * 12

    monkeypatch.setattr(dns_secure, "time", clock)
    monkeypatch.setattr(dns_state, "time", clock)
    monkeypatch.setattr(dns_secure, "_fragmented_https_get", get)
    monkeypatch.setattr(dns_message, "parse_response",
                        lambda *args: (dns_message.OK, (("192.0.2.1",), 30)))

    def lookup():
        return dns_secure.doh_lookup("site.test", "A", 1, queue.Queue(),
                               deadline=clock.now + dns.RESOLVE_BUDGET)[0]

    while lookup() != dns_message.OK:
        pass
    online[0] = False
    end = clock.now + minutes * 60
    while clock.now < end:
        assert lookup() == dns_message.TRANSPORT_FAIL
        clock.now += 5
    online[0] = True
    assert dns_message.OK in [lookup() for _ in range(3)]
    before = clock.now                      # and it stays first from then on
    assert lookup() == dns_message.OK and clock.now == before

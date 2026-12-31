"""Whom a lookup asks, in which order, and what it makes of each answer.

Everything outside HelloShard is simulated by `World`: secure and ordinary DNS
servers, the system's own lookup, this computer's routes and the clock. The
code that looks names up runs as it is, down to the packets it sends.
"""
from __future__ import annotations

import base64
import errno
import socket
import ssl
import struct
import time

import pytest

from helloshard import (
    config, dns, dns_rules, dns_secure, dns_state, events, networks, problems, routes)

A, AAAA, SYSTEM = "A", "AAAA", "system"
CUSTOM = "https://resolver.test/profile"
SITE = "site.example"
_TYPES = {1: A, 28: AAAA}
_OFFLINE = routes.offline          # conftest.py replaces it for every other test


def found(*addresses, ttl=300):
    return "found", addresses, ttl


def negative(kind, ttl=None):
    """"nxdomain" or "nodata"; `ttl` is what the zone allows it to be kept."""
    return kind, (), ttl


NXDOMAIN, NODATA = negative("nxdomain"), negative("nodata")
SERVFAIL, REFUSED = ("servfail", (), None), ("refused", (), None)
RCODES = {"found": 0, "nodata": 0, "servfail": 2, "nxdomain": 3, "refused": 5}


def record(kind, ttl, data, owner=b"\xc0\x0c", rclass=1):
    return owner + struct.pack("!HHIH", kind, rclass, ttl, len(data)) + data


def address_record(address, ttl=300, **options):
    family, kind = (socket.AF_INET6, 28) if ":" in address else (socket.AF_INET, 1)
    return record(kind, ttl, socket.inet_pton(family, address), **options)


def soa(minimum, ttl=3600):
    return record(6, ttl, b"\0\0" + struct.pack("!5I", 1, 2, 3, 4, minimum))


def reply(query, answer):
    """The packet a server sends for `answer`."""
    kind, addresses, ttl = answer
    authority = [soa(ttl)] if kind in ("nxdomain", "nodata") and ttl is not None else []
    return (query[:2] + struct.pack("!5H", 0x8180 | RCODES[kind], 1, len(addresses),
                                    len(authority), 0) + query[12:]
            + b"".join(address_record(address, ttl) for address in addresses)
            + b"".join(authority))


def question(query):
    labels, at = [], 12
    while query[at]:
        labels.append(query[at + 1:at + 1 + query[at]].decode())
        at += 1 + query[at]
    return ".".join(labels), _TYPES[int.from_bytes(query[at + 1:at + 3], "big")]


class World:
    """Answers are given by record type, or by (server, record type). One that
    is missing means silence. An exception is raised, a function is called."""

    def __init__(self):
        self.now, self.slept = 5000.0, 0.0
        self.secure, self.udp, self.tcp, self.system = {}, {}, {}, {}
        self.routes = {socket.AF_INET: "198.51.100.7", socket.AF_INET6: "2001:db8:9::7"}
        self.probes = 0             # how often it was asked for a route
        self.asked = []             # (how, server, name, record type)
        self.asked_at = []          # and when
        self.sockets = []
        self.requests = []          # everything given to the secure transport
        self.chunk = 65536          # most bytes that arrive over TCP at once
        self.log = []
        self.put = self.log.append  # so that the world can be the log too

    def answer(self, how, server, query, timeout):
        name, kind = question(query)
        self.asked.append((how, server, name, kind))
        self.asked_at.append(self.now)
        given = getattr(self, how)
        answer = given.get((server, kind), given.get(kind))
        if callable(answer):
            answer = answer()
        if answer is None:
            self.now += timeout
            raise TimeoutError("timed out")
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, bytes) else reply(query, answer)

    def get(self, host, path, **options):
        self.requests.append((host, path, options))
        encoded = path.split("dns=")[-1]
        query = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        packet = self.answer("secure", host, query, options["timeout"])
        if packet[:5] == b"HTTP ":
            return int(packet[5:]), reply(query, found("203.0.113.99"))     # not to be believed
        return 200, packet

    def getaddrinfo(self, host, port, *_args, **_options):
        self.asked.append((SYSTEM, None, host, None))
        self.asked_at.append(self.now)
        answer = self.system.get(host, socket.gaierror(socket.EAI_NONAME, "unknown"))
        if isinstance(answer, Exception):
            raise answer
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, 1, 6, "", (ip, port))
                for ip in answer]

    def own(self, address):
        return address in ("127.0.0.1", "::1", *self.routes.values())

    # What the tests ask about
    def how(self):
        """(how, record type) of every question so far, without repeats."""
        return list(dict.fromkeys((how, kind) for how, _server, _name, kind in self.asked))

    def servers(self, how):
        return [server for used, server, _name, _kind in self.asked if used == how]

    def told(self):
        """What Activity shows by default: the messages above DEBUG."""
        return [entry.kind for entry in self.log if isinstance(entry, events.Event)]


class Socket:
    """The part of a socket that lookups use."""

    def __init__(self, world, family, kind):
        self.world, self.family, self.kind = world, family, kind
        self.timeout, self.closed, self.incoming = None, False, None
        world.sockets.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        self.closed = True

    def settimeout(self, seconds):
        self.timeout = seconds

    def check(self, address):
        if (":" in address[0]) != (self.family == socket.AF_INET6):
            raise socket.gaierror(socket.EAI_FAMILY, "Address family for hostname not supported")

    def bind(self, address):
        self.check(address)
        if not self.world.own(address[0]):
            raise OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")

    def connect(self, address):
        self.check(address)
        self.server, self.port = address
        if self.kind == socket.SOCK_DGRAM:
            self.world.probes += 1
        if self.world.own(self.server):
            self.name = self.server
        elif self.world.routes.get(self.family) is None:
            raise OSError(errno.ENETUNREACH, "Network is unreachable")
        else:
            self.name = self.world.routes[self.family]

    def getsockname(self):
        return self.name, 40000

    def send(self, query):
        assert self.port == 53
        self.incoming = self.world.answer("udp", self.server, query, self.timeout)

    def sendall(self, framed):
        assert self.port == 53
        assert int.from_bytes(framed[:2], "big") == len(framed) - 2
        packet = self.world.answer("tcp", self.server, framed[2:], self.timeout)
        if packet[:4] == b"CUT ":
            self.incoming = packet[4:]
        else:
            self.incoming = len(packet).to_bytes(2, "big") + packet

    def recv(self, most):
        assert not self.closed
        size = min(most, self.world.chunk) if self.kind == socket.SOCK_STREAM else most
        data, self.incoming = self.incoming[:size], self.incoming[size:]
        return data


@pytest.fixture
def world(monkeypatch, tmp_path):
    here = World()
    (tmp_path / "hosts").write_text("127.0.0.1 localhost\n")
    monkeypatch.setattr(dns_secure, "_fragmented_https_get", here.get)
    monkeypatch.setattr(dns_rules, "_HOSTS_FILE", str(tmp_path / "hosts"))
    monkeypatch.setattr(routes, "offline", _OFFLINE)
    monkeypatch.setattr(networks, "suspended_seconds", lambda: here.slept)
    monkeypatch.setattr(networks, "ipv6_neighbours", tuple)
    monkeypatch.setattr(socket, "socket", lambda family, kind: Socket(here, family, kind))
    monkeypatch.setattr(socket, "getaddrinfo", here.getaddrinfo)
    monkeypatch.setattr(time, "monotonic", lambda: here.now)
    monkeypatch.setattr(time, "sleep", lambda seconds: setattr(here, "now", here.now + seconds))
    here.hosts = tmp_path / "hosts"
    dns_state.clear_caches()
    dns_state.forget_recovery()
    yield here
    assert all(used.closed for used in here.sockets)
    monkeypatch.undo()
    dns_state.clear_caches()
    dns_state.forget_recovery()


def resolve(world, host=SITE, secure=True, **options):
    """The address, or the kind of problem."""
    try:
        return dns.resolve_doh(host, secure, world, **options)
    except OSError as exc:
        return problems.of(exc)


# ── Whom to ask, and when to stop ────────────────────────────────────────────
S_A, S_AAAA = ("secure", A), ("secure", AAAA)
U_A, U_AAAA, T_A, T_AAAA = ("udp", A), ("udp", AAAA), ("tcp", A), ("tcp", AAAA)
SYS = (SYSTEM, None)
V4, V6 = found("192.0.2.1"), found("2001:db8::1")


@pytest.mark.parametrize("url", [None, CUSTOM])
@pytest.mark.parametrize("a, aaaa, result, asked", [
    (V4, V6, "192.0.2.1", [S_A]),
    (NXDOMAIN, V6, problems.SITE_MISSING, [S_A]),
    (SERVFAIL, V6, problems.DNS_BROKEN, [S_A]),
    (NODATA, V6, "2001:db8::1", [S_A, S_AAAA]),
    (NODATA, NXDOMAIN, problems.SITE_MISSING, [S_A, S_AAAA]),
    (NODATA, SERVFAIL, problems.DNS_BROKEN, [S_A, S_AAAA]),
    (NODATA, NODATA, problems.NO_ADDRESS, [S_A, S_AAAA]),
    (NODATA, None, problems.SECURE_DNS, [S_A, S_AAAA]),
    (None, V6, problems.SECURE_DNS, [S_A]),
    (REFUSED, V6, problems.SECURE_DNS, [S_A]),
])
def test_secure_dns_alone(world, url, a, aaaa, result, asked):
    world.secure = {A: a, AAAA: aaaa}
    world.udp = world.tcp = {A: V4, AAAA: V6}
    world.system = {SITE: ["192.0.2.99"]}
    assert resolve(world, custom_doh_url=url) == result
    assert world.how() == asked


@pytest.mark.parametrize("a, aaaa", [(None, None), (NODATA, None), (None, NODATA)])
def test_a_custom_resolver_is_the_only_one_asked_even_with_the_fallback_on(world, a, aaaa):
    world.secure = {A: a, AAAA: aaaa}
    world.udp = world.tcp = {A: V4, AAAA: V6}
    world.system = {SITE: ["192.0.2.99"]}
    assert resolve(world, custom_doh_url=CUSTOM, allow_fallback=True) == problems.SECURE_DNS
    assert set(world.servers("secure")) == {"resolver.test"}
    assert {how for how, _kind in world.how()} == {"secure"}


DOWN = ConnectionResetError("reset")        # fails at once, so that time is left
TO_PUBLIC = "dns_to_public"


@pytest.mark.parametrize("secure, udp, tcp, result, asked, told", [
    # Secure DNS answered, so nobody else is asked, whatever it said.
    ({A: V4}, {}, {}, "192.0.2.1", [S_A], []),
    ({A: NXDOMAIN}, {A: V4}, {}, problems.SITE_MISSING, [S_A], []),
    ({A: SERVFAIL}, {A: V4}, {}, problems.DNS_BROKEN, [S_A], []),
    ({A: NODATA, AAAA: V6}, {A: V4}, {}, "2001:db8::1", [S_A, S_AAAA], ["resolved_v6"]),
    ({A: NODATA, AAAA: NODATA}, {A: V4}, {}, problems.NO_ADDRESS, [S_A, S_AAAA], []),
    # It did not: ordinary DNS over UDP, then over TCP.
    ({A: DOWN}, {A: V4}, {}, "192.0.2.1", [S_A, U_A], [TO_PUBLIC, "resolved_udp"]),
    ({A: DOWN}, {A: DOWN}, {A: V4}, "192.0.2.1", [S_A, U_A, T_A], [TO_PUBLIC, "resolved_tcp"]),
    # Anyone could have sent an unprotected "no such site": ask on.
    ({A: DOWN}, {A: NXDOMAIN}, {A: V4}, "192.0.2.1", [S_A, U_A, T_A],
     [TO_PUBLIC, "resolved_tcp"]),
    ({A: DOWN}, {A: NODATA}, {A: V4}, "192.0.2.1", [S_A, U_A, T_A],
     [TO_PUBLIC, "resolved_tcp"]),
    # Then for IPv6, in the same order.
    ({A: DOWN, AAAA: V6}, {A: DOWN}, {A: NXDOMAIN}, "2001:db8::1",
     [S_A, U_A, T_A, S_AAAA], [TO_PUBLIC, "resolved_v6"]),
    ({A: DOWN, AAAA: NXDOMAIN}, {A: DOWN, AAAA: V6}, {A: DOWN}, problems.SITE_MISSING,
     [S_A, U_A, T_A, S_AAAA], [TO_PUBLIC]),
    ({A: DOWN, AAAA: SERVFAIL}, {A: DOWN, AAAA: V6}, {A: DOWN}, problems.DNS_BROKEN,
     [S_A, U_A, T_A, S_AAAA], [TO_PUBLIC]),
    ({A: DOWN, AAAA: DOWN}, {A: DOWN, AAAA: V6}, {A: DOWN}, "2001:db8::1",
     [S_A, U_A, T_A, S_AAAA, U_AAAA], [TO_PUBLIC, "resolved_v6_udp"]),
    ({A: DOWN, AAAA: DOWN}, {A: DOWN, AAAA: DOWN}, {A: DOWN, AAAA: V6}, "2001:db8::1",
     [S_A, U_A, T_A, S_AAAA, U_AAAA, T_AAAA], [TO_PUBLIC, "resolved_v6_tcp"]),
    # Nobody said whether there is an IPv4 address, so "no IPv6" settles nothing.
    ({A: DOWN, AAAA: NODATA}, {A: DOWN, AAAA: V6}, {A: DOWN}, "2001:db8::1",
     [S_A, U_A, T_A, S_AAAA, U_AAAA], [TO_PUBLIC, "resolved_v6_udp"]),
    # The system comes last.
    ({A: DOWN, AAAA: DOWN}, {A: DOWN, AAAA: DOWN}, {A: DOWN, AAAA: DOWN}, "192.0.2.99",
     [S_A, U_A, T_A, S_AAAA, U_AAAA, T_AAAA, SYS], [TO_PUBLIC, "dns_to_system"]),
    ({A: NODATA, AAAA: DOWN}, {AAAA: DOWN}, {AAAA: DOWN}, "192.0.2.99",
     [S_A, S_AAAA, U_AAAA, T_AAAA, SYS], ["dns_to_system"]),
])
def test_the_way_through_the_fallback(world, secure, udp, tcp, result, asked, told):
    world.secure, world.udp, world.tcp = secure, udp, tcp
    world.system = {SITE: ["192.0.2.99"]}
    assert resolve(world, allow_fallback=True) == result
    assert world.how() == asked
    assert world.told() == told


def test_silent_servers_cannot_use_up_more_than_the_time_for_one_name(world):
    began = world.now
    with pytest.raises(socket.gaierror, match="within 6s") as caught:
        dns.resolve_doh(SITE, True, world, allow_fallback=True)
    assert caught.value.errno == socket.EAI_AGAIN
    assert config.RESOLVE_BUDGET - 0.2 <= world.now - began <= config.RESOLVE_BUDGET
    assert SYS not in world.how()           # it cannot be told to hurry
    # Secure DNS gets one half of it, so that ordinary DNS still has its turn.
    assert world.servers("secure") == ["1.1.1.1", "8.8.8.8"]
    assert world.servers("udp") == ["1.1.1.1", "8.8.8.8"]
    first = [how for how, *_rest in world.asked].index("udp")
    assert world.asked_at[first] - began == config.RESOLVE_BUDGET / 2


def test_a_server_that_is_silent_over_tcp_is_given_up_in_time(world):
    world.secure, world.udp, world.tcp = {A: DOWN}, {A: DOWN}, {("8.8.8.8", A): V4}
    began = world.now
    assert resolve(world, allow_fallback=True) == "192.0.2.1"
    assert world.now - began == config.UDP_DNS_TIMEOUT


def test_without_a_fallback_secure_dns_may_use_all_the_time(world):
    began = world.now
    assert resolve(world) == problems.SECURE_DNS
    assert world.now - began == config.RESOLVE_BUDGET
    assert world.servers("secure") == ["1.1.1.1", "8.8.8.8", "94.140.14.14", "1.0.0.1"]


def test_a_custom_resolver_gets_more_time_for_its_only_try(world):
    began = world.now
    assert resolve(world, custom_doh_url=CUSTOM) == problems.SECURE_DNS
    assert world.now - began == config.DOH_TIMEOUT


@pytest.mark.parametrize("how", ["udp", "tcp"])
def test_ordinary_servers_are_asked_in_turn(world, how):
    world.secure, world.udp = {A: DOWN}, {A: DOWN}
    getattr(world, how).update({A: DOWN, ("9.9.9.9", A): V4, ("8.8.8.8", A): NXDOMAIN})
    assert resolve(world, allow_fallback=True) == "192.0.2.1"
    assert world.servers(how) == ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


@pytest.mark.parametrize("missing, given, expected", [
    (socket.AF_INET6, {A: V4}, 8), (socket.AF_INET, {AAAA: V6}, 2)])
@pytest.mark.parametrize("how", ["udp", "tcp"])
def test_ordinary_servers_out_of_reach_are_left_out(world, how, missing, given, expected):
    world.routes[missing] = None
    world.secure = {A: DOWN, AAAA: DOWN}
    world.udp = {A: DOWN, AAAA: DOWN}
    world.tcp = {A: DOWN, AAAA: DOWN}
    resolve(world, allow_fallback=True)
    used = world.servers(how)
    assert len(used) == 2 * expected
    assert all((":" in server) == (missing == socket.AF_INET) for server in used)


def test_reply_over_tcp_may_come_in_pieces(world):
    world.secure, world.udp, world.tcp, world.chunk = {A: DOWN}, {A: DOWN}, {A: V4}, 1
    assert resolve(world, allow_fallback=True) == "192.0.2.1"


@pytest.mark.parametrize("cut", [b"CUT ", b"CUT \0", b"CUT \0\x40", b"CUT \0\x40half"])
def test_a_reply_over_tcp_that_is_cut_off_is_no_answer(world, cut):
    world.secure, world.udp = {A: DOWN}, {A: DOWN}
    world.tcp = {("1.1.1.1", A): cut, A: V4}
    assert resolve(world, allow_fallback=True) == "192.0.2.1"
    assert world.servers("tcp") == ["1.1.1.1", "8.8.8.8"]


@pytest.mark.parametrize("ttl, kept", [(0, 30), (29, 30), (31, 31)])
@pytest.mark.parametrize("how", ["secure", "udp", "tcp"])
def test_an_answer_is_kept_for_half_a_minute_at_least(world, how, ttl, kept):
    world.secure, world.udp, world.tcp = {A: DOWN}, {A: DOWN}, {A: DOWN}
    getattr(world, how)[A] = found("192.0.2.1", ttl=ttl)
    resolve(world, allow_fallback=True)
    asked = len(world.asked)
    world.now += kept - 0.5
    assert resolve(world, allow_fallback=True) == "192.0.2.1" and len(world.asked) == asked
    world.now += 1
    assert resolve(world, allow_fallback=True) == "192.0.2.1" and len(world.asked) > asked


@pytest.mark.parametrize("how, url", [("secure", None), ("secure", CUSTOM), ("udp", None), ("tcp", None)])
def test_an_ipv6_address_is_remembered_as_well(world, how, url):
    world.secure = {A: NODATA, AAAA: DOWN}
    world.udp, world.tcp = {AAAA: DOWN}, {AAAA: DOWN}
    getattr(world, how)[AAAA] = V6
    assert resolve(world, allow_fallback=True, custom_doh_url=url) == "2001:db8::1"
    asked = len(world.asked)
    assert resolve(world, allow_fallback=True, custom_doh_url=url) == "2001:db8::1"
    assert len(world.asked) == asked


# ── What is remembered ───────────────────────────────────────────────────────
def test_no_answer_is_kept_for_longer_than_a_day(world):
    world.secure = {A: found("192.0.2.1", ttl=10 * config.DNS_TTL_MAX)}
    resolve(world)
    world.now += config.DNS_TTL_MAX - 1
    resolve(world)
    assert len(world.asked) == 1
    world.now += 2
    resolve(world)
    assert len(world.asked) == 2


@pytest.mark.parametrize("url", [None, CUSTOM])
@pytest.mark.parametrize("a, aaaa, kept", [
    (negative("nxdomain", 100), None, 100),
    (negative("nxdomain", 1), None, 15),            # the zone asks for too little
    (negative("nxdomain", 9999), None, 600),        # or for too much
    (NXDOMAIN, None, 30),                           # or says nothing
    (negative("nodata", 90), negative("nxdomain", 70), 70),
    (negative("nodata", 90), negative("nodata", 80), 80),
    (negative("nodata", 80), negative("nodata", 90), 80),
    (SERVFAIL, None, 5),
    (NODATA, SERVFAIL, 5),
])
def test_how_long_a_site_stays_missing(world, url, a, aaaa, kept):
    world.secure = {A: a, AAAA: aaaa}
    first = resolve(world, custom_doh_url=url)
    asked = len(world.asked)
    world.now += kept - 0.5
    assert resolve(world, custom_doh_url=url) == first and len(world.asked) == asked
    world.now += 1
    assert resolve(world, custom_doh_url=url) == first and len(world.asked) == 2 * asked


def test_a_failure_is_not_remembered(world):
    assert resolve(world) == problems.SECURE_DNS
    world.secure = {A: V4}
    assert resolve(world) == "192.0.2.1"


def test_answers_are_kept_apart_by_resolver_and_fallback(world):
    world.secure = {A: V4, ("resolver.test", A): found("192.0.2.2")}
    for _ in range(2):
        assert resolve(world) == "192.0.2.1"
        assert resolve(world, custom_doh_url=CUSTOM) == "192.0.2.2"
        assert resolve(world, allow_fallback=True) == "192.0.2.1"
    assert len(world.asked) == 3


@pytest.mark.parametrize("answer", [found("192.0.2.1", ttl=9000), negative("nxdomain", 600)])
def test_only_so_many_names_are_remembered(world, answer):
    world.secure = {A: answer}
    for number in range(config.DNS_CACHE_MAX):
        resolve(world, f"n{number}.example")
    resolve(world, "n0.example")                    # used again, so not the oldest any more
    assert len(world.asked) == config.DNS_CACHE_MAX
    resolve(world, "one-more.example")
    resolve(world, "n0.example")
    assert len(world.asked) == config.DNS_CACHE_MAX + 1
    resolve(world, "n1.example")
    assert len(world.asked) == config.DNS_CACHE_MAX + 2


def test_another_network_starts_from_nothing(world):
    world.secure = {A: V4, ("1.1.1.1", A): DOWN}
    assert resolve(world) == "192.0.2.1"
    world.secure = {A: found("192.0.2.2")}
    dns_state.clear_caches()
    assert resolve(world) == "192.0.2.2"
    assert world.servers("secure") == ["1.1.1.1", "8.8.8.8", "1.1.1.1"]     # no grudge either


def test_connections_kept_open_end_with_their_network(world, monkeypatch):
    closed = []
    monkeypatch.setattr(dns_state, "close_idle", lambda: closed.append(1))
    dns_state.clear_caches(resume_only=True)            # it did not sleep
    assert closed == []
    dns_state.clear_caches()
    assert closed == [1]


@pytest.mark.parametrize("asleep, again", [(0.5, 1), (2.0, 2)])
def test_a_wake_is_noticed_by_the_lookup_itself(world, asleep, again):
    world.secure = {A: V4}
    resolve(world)
    world.slept += asleep
    resolve(world)
    assert len(world.asked) == again


# ── Secure DNS servers ───────────────────────────────────────────────────────
@pytest.mark.parametrize("bad", [
    TimeoutError(), DOWN, b"HTTP 503", b"HTTP 404", b"short", REFUSED,
    ssl.SSLCertVerificationError("self-signed")])
def test_a_server_that_fails_is_asked_last_for_a_while(world, bad):
    world.secure = {("1.1.1.1", A): bad, A: V4}
    for number in range(2):
        assert resolve(world, f"n{number}.example") == "192.0.2.1"
    assert world.servers("secure") == ["1.1.1.1", "8.8.8.8", "8.8.8.8"]
    world.now += config.DOH_RETRY_AFTER + 1
    resolve(world, "later.example")
    assert world.servers("secure")[3:] == ["1.1.1.1", "8.8.8.8"]
    world.now += config.DOH_RETRY_AFTER + 1         # twice as long the second time
    resolve(world, "later-still.example")
    assert world.servers("secure")[5:] == ["8.8.8.8"]


def test_lookups_that_fail_together_count_once(world):
    """Otherwise a page with many names would put a server off for a quarter of an hour."""
    server = config.DOH_SERVERS[0]
    for _ in range(5):
        dns_state.doh_mark(server, False)
    world.now += config.DOH_RETRY_AFTER - 1
    assert dns_state.doh_demoted(server)
    world.now += 2
    assert not dns_state.doh_demoted(server)


def test_every_server_is_tried_when_no_way_out_can_be_found(world):
    """The check may be wrong, as with some VPNs."""
    world.routes = {}
    world.secure = {A: DOWN, ("8.8.4.4", A): V4}
    assert resolve(world) == "192.0.2.1"


@pytest.mark.parametrize("missing, others", [(socket.AF_INET6, 7), (socket.AF_INET, 3)])
def test_secure_servers_out_of_reach_are_left_out(world, missing, others):
    world.routes[missing] = None
    world.secure = {A: DOWN}
    resolve(world)
    used = world.servers("secure")
    assert len(used) == others
    assert all((":" in server) == (missing == socket.AF_INET) for server in used)


def test_one_server_that_cannot_read_a_site_proves_nothing(world):
    """With no second opinion the site is not to blame, and neither is secure DNS."""
    world.secure = {("1.1.1.1", A): SERVFAIL, A: DOWN}
    assert resolve(world) == problems.SECURE_DNS
    assert dns_state.secure_dns_failures() == 0
    world.udp = {A: V4}
    dns_state.clear_caches()
    assert resolve(world, allow_fallback=True) == "192.0.2.1"


@pytest.mark.parametrize("url, count", [(None, len(config.DOH_SERVERS)), (CUSTOM, 1)])
def test_only_rejected_certificates(world, url, count):
    world.secure = {A: ssl.SSLCertVerificationError("bad")}
    assert resolve(world, custom_doh_url=url) == problems.SECURE_DNS
    event, = [entry for entry in world.log if isinstance(entry, events.Event)]
    assert (event.kind, event.fields) == ("dns_certificate", {"count": count, "host": SITE})


def test_a_resolver_without_encryption_is_never_asked(world):
    world.secure = {A: V4}
    with pytest.raises(ValueError):
        dns.resolve_doh(SITE, True, world, custom_doh_url="http://resolver.test/q")
    assert world.asked == []


def test_rejected_certificates_are_reported_with_their_number(world):
    world.secure = {A: DOWN, ("8.8.8.8", A): ssl.SSLCertVerificationError("bad"),
                    ("1.0.0.1", A): ssl.SSLCertVerificationError("bad")}
    assert resolve(world) == problems.SECURE_DNS
    event, = [entry for entry in world.log if isinstance(entry, events.Event)]
    assert (event.kind, event.fields) == ("dns_certificate", {"count": 2, "host": SITE})


@pytest.mark.parametrize("url, expected", [
    ("https://resolver.test/profile",
     ("resolver.test", "/profile?dns=", "resolver.test", "resolver.test", 443)),
    ("https://resolver.test", ("resolver.test", "/dns-query?dns=", "resolver.test",
                               "resolver.test", 443)),
    ("https://resolver.test:8443/", ("resolver.test", "/dns-query?dns=", "resolver.test",
                                     "resolver.test", 8443)),
    ("https://resolver.test/q?id=7", ("resolver.test", "/q?id=7&dns=", "resolver.test",
                                      "resolver.test", 443)),
    ("https://[2001:db8::53]/q", ("2001:db8::53", "/q?dns=", "2001:db8::53",
                                  "[2001:db8::53]", 443)),
])
def test_the_request_to_a_custom_resolver(world, url, expected):
    world.secure = {A: V4}
    assert resolve(world, custom_doh_url=url) == "192.0.2.1"
    (host, path, options), = world.requests
    start, encoded = path.split("dns=")
    assert (host, start + "dns=", options["tls_hostname"], options["host_header"],
            options["port"]) == expected
    assert "=" not in encoded
    assert options["endpoint"] == url and options["timeout"] == config.DOH_TIMEOUT
    assert options["headers"] == {"Accept": "application/dns-message",
                                  "User-Agent": dns_secure.USER_AGENT}


@pytest.mark.parametrize("url, shown", [
    ("https://dns.example/secret-profile", "dns.example"), ("https://dns.example:8443/x", "dns.example:8443"),
    ("https://[2001:db8::53]/x", "[2001:db8::53]"), ("", None), (None, None),
    ("https://user@dns.example/", None), ("https://dns.example/#part", None),
    ("https://dns.example/caf\u00e9", None), ("https://dns.example/\u200b", None),
    ("http://dns.example/", None), ("https:///path", None), ("https://dns.example:x/", None)])
def test_what_is_shown_of_a_resolver(url, shown):
    assert dns_secure.resolver_authority(url) == shown


def test_the_request_to_a_built_in_resolver(world):
    world.secure = {A: DOWN}
    resolve(world)
    assert [(host, path.split("?")[0], options["tls_hostname"], options["host_header"],
             options["port"], options["endpoint"], options["timeout"])
            for host, path, options in world.requests] == [
        (host, "/dns-query", host, f"[{host}]" if ":" in host else host, 443, server,
         config.DOH_ATTEMPT_TIMEOUT)
        for server in config.DOH_SERVERS
        for host in [server.removeprefix("https://").removesuffix("/dns-query").strip("[]")]]


def test_a_lookup_stops_asking_once_the_network_has_changed(world):
    def switch():
        dns_state.clear_caches()
        world.secure = {A: V4}
        return DOWN

    world.secure = {A: switch}
    assert resolve(world) == "192.0.2.1"
    assert world.servers("secure") == ["1.1.1.1", "1.1.1.1"]


@pytest.mark.parametrize("answer, works", [(V4, True), (NXDOMAIN, True), (None, False)])
@pytest.mark.parametrize("url", [None, CUSTOM])
def test_whether_secure_dns_works(world, url, answer, works):
    world.secure = {A: answer}
    assert dns_secure.secure_dns_works(url) is works
    assert {name for _how, _server, name, _kind in world.asked} == {"example.com"}
    assert dns_state.secure_dns_failures() == 0       # a check is not a failed lookup


# ── The way out ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize("ipv4, ipv6, expected", [
    ("198.51.100.7", None, False), (None, "2001:db8:9::7", False), (None, None, True),
    ("127.0.0.1", "::1", True), ("0.0.0.0", "::", True), (None, "fe80::1", True)])
def test_offline(world, ipv4, ipv6, expected):
    world.routes = {socket.AF_INET: ipv4, socket.AF_INET6: ipv6}
    assert routes.offline() is expected
    world.routes = {socket.AF_INET: "198.51.100.7"}
    assert routes.offline() is False               # never from memory


def test_a_route_is_remembered_for_half_a_minute(world):
    assert dns.ipv6_available() is True
    world.routes[socket.AF_INET6] = None
    world.now += 29
    assert dns.ipv6_available() is True
    world.now += 2
    assert dns.ipv6_available() is False
    world.routes[socket.AF_INET6] = "2001:db8:9::7"
    assert dns.ipv6_available() is False
    dns_state.clear_caches()
    assert dns.ipv6_available() is True and world.probes == 3


def test_a_route_found_during_a_switch_is_not_remembered(world, monkeypatch):
    connect = Socket.connect

    def switching(sock, address):
        monkeypatch.setattr(Socket, "connect", connect)
        dns_state.clear_caches()
        connect(sock, address)

    monkeypatch.setattr(Socket, "connect", switching)
    assert dns.ipv6_available() is True
    world.routes[socket.AF_INET6] = None
    assert dns.ipv6_available() is False


@pytest.mark.parametrize("address, ipv4, ipv6, expected", [
    ("198.51.100.7", "198.51.100.7", None, False),      # still ours
    ("203.0.113.5", "198.51.100.7", None, True),
    ("203.0.113.5", None, "2001:db8:9::7", True),
    ("2001:db8:5::5", "198.51.100.7", None, True),
    ("203.0.113.5", None, None, False),                 # it may still come back
])
def test_whether_an_address_is_lost(world, address, ipv4, ipv6, expected):
    world.routes = {socket.AF_INET: ipv4, socket.AF_INET6: ipv6}
    assert routes.is_stranded(address) is expected


def test_an_address_that_cannot_be_checked_counts_as_ours(world, monkeypatch):
    def full(*_args):
        raise OSError(errno.EMFILE, "Too many open files")
    monkeypatch.setattr(Socket, "bind", full)
    assert routes.is_stranded("203.0.113.5") is False


@pytest.mark.parametrize("answer, missing, result", [
    ({A: V4}, socket.AF_INET, problems.NO_ROUTE),
    ({A: NODATA, AAAA: V6}, socket.AF_INET6, problems.NO_ROUTE),
    ({A: V4}, socket.AF_INET6, "192.0.2.1"),
    ({A: NODATA, AAAA: V6}, socket.AF_INET, "2001:db8::1"),
])
def test_an_address_without_a_way_to_it(world, answer, missing, result):
    world.secure = answer
    world.routes[missing] = None
    assert resolve(world) == result


def test_no_route_says_which_kind_is_missing(world):
    world.secure, world.routes[socket.AF_INET6] = {A: NODATA, AAAA: V6}, None
    with pytest.raises(socket.gaierror, match="only to IPv6 2001:db8::1") as caught:
        dns.resolve_doh(SITE, True, world)
    assert caught.value.errno == socket.EAI_NONAME
    world.secure, world.routes = {A: V4}, {socket.AF_INET6: "2001:db8:9::7"}
    dns_state.clear_caches()
    with pytest.raises(socket.gaierror, match="only to IPv4 192.0.2.1"):
        dns.resolve_doh(SITE, True, world)


# ── Names that are not asked for ─────────────────────────────────────────────
@pytest.mark.parametrize("secure", [True, False])
def test_an_address_needs_no_lookup(world, secure):
    for address in ("192.0.2.5", "2001:db8::5", "127.0.0.1"):
        assert resolve(world, address, secure) == address
        assert dns.connection_targets(address, secure, world, None, False) == ((address,), False)
    assert world.asked == []


@pytest.mark.parametrize("bad", ["a..example", ".example", "a" * 64 + ".example", "bücher.example",
                                 ".".join(["a" * 63] * 3 + ["b" * 62]), ""])
def test_a_name_that_cannot_exist_is_refused(world, bad):
    assert resolve(world, bad) == problems.BAD_NAME
    with pytest.raises(OSError) as caught:
        dns.connection_targets(bad, True, world, None, False)
    assert problems.of(caught.value) == problems.BAD_NAME and world.asked == []


def test_a_name_may_be_as_long_as_dns_allows(world):
    world.secure = {A: V4}
    for name in ("a" * 63 + ".example", ".".join(["a" * 63] * 3 + ["b" * 61]), "a.example."):
        assert resolve(world, name) == "192.0.2.1"
    assert world.asked[-1][2] == "a.example"        # without the empty label at the end


@pytest.mark.parametrize("name", ["router", "nas.local", "tv.lan", "a.home.arpa", "NAS.Local.",
                                  "x.internal", "y.localdomain", "z.localhost", "i.intranet",
                                  "h.home"])
def test_local_names_go_to_the_system(world, name):
    world.system = {name: ["fd00::5", "10.0.0.5", "10.0.0.5"]}
    assert resolve(world, name) == "10.0.0.5"       # IPv4 first
    assert dns.connection_targets(name, True, world, None, False) == (("fd00::5", "10.0.0.5"), False)
    assert world.how() == [SYS]


@pytest.mark.parametrize("ask", [
    lambda world: dns.resolve_doh("nas.local", True, world),
    lambda world: dns.connection_targets("nas.local", True, world, None, False)])
def test_a_local_name_without_an_address(world, ask):
    world.system = {"nas.local": []}
    with pytest.raises(socket.gaierror, match="no usable address for nas.local") as caught:
        ask(world)
    assert problems.of(caught.value) == problems.NO_ADDRESS


def test_the_hosts_file_comes_first(world):
    world.hosts.write_text("# comment\n\nnonsense line\n2001:db8::7 both.example\n"
                           "192.0.2.7 Both.example other.example # note\n192.0.2.8 both.example\n"
                           "2001:db8::8 other.example\n0.0.0.0 ads.example\n"
                           "2001:db8::1 six.example\n2001:db8::2 six.example\n"
                           "192.0.2 site.example\n")
    assert resolve(world, "both.example") == resolve(world, "BOTH.example.") == "192.0.2.7"
    assert resolve(world, "other.example") == "192.0.2.7"
    assert resolve(world, "six.example") == "2001:db8::1"
    assert resolve(world, "ads.example") == problems.BLOCKED
    assert dns.connection_targets("both.example", True, world, None, False) == (
        ("192.0.2.7",), False)
    with pytest.raises(dns_rules.BlockedByDNS):
        dns.connection_targets("ads.example", True, world, None, False)
    assert world.asked == []
    world.secure = {A: V4}
    assert resolve(world) == "192.0.2.1"            # "192.0.2" is not an address


def test_a_changed_hosts_file_is_read_again(world):
    world.secure = {A: V4}
    world.hosts.write_text("192.0.2.7 site.example\n")
    assert resolve(world) == "192.0.2.7"
    world.hosts.write_text("192.0.2.70 site.example\n")
    assert resolve(world) == "192.0.2.70"
    world.hosts.unlink()
    assert resolve(world) == "192.0.2.1"


# ── Ordinary DNS by choice, as during a Wi-Fi sign-in ────────────────────────
def test_the_system_is_asked_when_secure_dns_is_off(world):
    world.system = {SITE: ["2001:db8::9", "192.0.2.9", "192.0.2.9", "192.168.1.1"]}
    assert resolve(world, secure=False) == "192.0.2.9"
    assert dns.connection_targets(SITE, False, world, None, False) == (
        ("2001:db8::9", "192.0.2.9", "192.168.1.1"), False)
    assert world.how() == [SYS]
    assert resolve(world, "missing.example", secure=False) == problems.SITE_MISSING


@pytest.mark.parametrize("name", ["localhost", "dev.example"])
def test_this_computer_can_be_reached_by_its_own_names_without_secure_dns(world, name):
    world.hosts.write_text("127.0.0.1 localhost dev.example\n")
    world.system = {name: ["127.0.0.1"]}
    assert resolve(world, name, secure=False) == "127.0.0.1"
    assert dns.connection_targets(name, False, world, None, False) == (("127.0.0.1",), False)
    assert world.servers(SYSTEM) == [None, None]


@pytest.mark.parametrize("answer, secure, private_ok, result", [
    ("192.168.1.1", True, False, problems.PRIVATE),
    ("192.168.1.1", True, True, "192.168.1.1"),
    ("192.168.1.1", False, False, "192.168.1.1"),       # a sign-in page
    ("127.0.0.1", False, False, problems.PRIVATE),
    ("127.0.0.1", False, True, "127.0.0.1"),
    ("198.51.100.7", True, False, problems.PRIVATE),    # this computer's public address
    ("0.0.0.0", True, True, problems.BLOCKED),
    ("0.0.0.0", False, True, problems.BLOCKED),
])
def test_public_names_that_lead_home(world, answer, secure, private_ok, result):
    world.secure, world.system = {A: found(answer)}, {SITE: [answer]}
    assert resolve(world, secure=secure, private_ok=private_ok) == result
    try:
        targets, _more = dns.connection_targets(SITE, secure, world, None, False, private_ok)
    except OSError as exc:
        targets = (problems.of(exc),)
    assert targets == (result,)


@pytest.mark.parametrize("address, public", [
    ("64:ff9b::c000:201", True), ("64:ff9b::c0a8:101", False), ("::ffff:192.0.2.1", True),
    ("::ffff:10.0.0.1", False), ("fd12::1", False), ("fe80::1", False), ("::", False)])
def test_other_ways_to_write_a_private_address(world, address, public):
    world.secure = {A: NODATA, AAAA: found(address)}
    result = resolve(world)
    assert (result not in (problems.PRIVATE, problems.BLOCKED)) is public


# ── Where a connection may go ────────────────────────────────────────────────
@pytest.mark.parametrize("answers, missing, expected", [
    ({A: found("192.0.2.1", "192.0.2.2")}, None, (("192.0.2.1", "192.0.2.2"), True)),
    ({A: found("192.0.2.1", "10.0.0.1")}, None, (("192.0.2.1",), True)),
    ({A: NODATA, AAAA: found("2001:db8::1", "2001:db8::2")}, None,
     (("2001:db8::1", "2001:db8::2"), False)),
    ({A: V4}, socket.AF_INET, ((), True)),              # IPv6 is worth asking for
    ({A: NODATA, AAAA: V6}, socket.AF_INET6, problems.NO_ROUTE),
])
def test_connection_targets(world, answers, missing, expected):
    world.secure = answers
    if missing:
        world.routes[missing] = None
    try:
        result = dns.connection_targets(SITE, True, world, None, False)
    except OSError as exc:
        result = problems.of(exc)
    assert result == expected


def test_connection_targets_after_the_fallback(world):
    world.secure, world.udp = {A: DOWN}, {A: V4}
    assert dns.connection_targets(SITE, True, world, None, True) == (("192.0.2.1",), True)


@pytest.mark.parametrize("url", [None, CUSTOM])
@pytest.mark.parametrize("answer, expected, kept", [
    (found("2001:db8::1", "2001:db8::2", ttl=60), ("2001:db8::1", "2001:db8::2"), 60),
    (found("::", "2001:db8::1", ttl=60), ("2001:db8::1",), 60),
    (negative("nodata", 40), (), 40), (SERVFAIL, (), 5), (NXDOMAIN, (), 0), (None, (), 0),
])
def test_ipv6_targets(world, url, answer, expected, kept):
    world.secure = {AAAA: answer}

    def ask():
        return dns.ipv6_targets(SITE, url, world, world.now + 3)

    assert ask() == expected
    asked = len(world.asked)
    assert {kind for _how, _server, _name, kind in world.asked} == {AAAA}
    if kept:
        world.now += kept - 0.5
        assert ask() == expected and len(world.asked) == asked
        world.now += 1
    assert ask() == expected and len(world.asked) > asked
    assert dns_state.secure_dns_failures() == 0           # nobody waited for it


def test_ipv6_targets_keeps_to_its_time_and_to_public_addresses(world):
    began = world.now
    assert dns.ipv6_targets(SITE, None, world, began + 2) == ()
    assert world.now - began == 2
    world.secure = {AAAA: found("fd00::1")}
    with pytest.raises(dns_rules.PrivateAddress):
        dns.ipv6_targets(SITE, None, world, world.now + 3)
    assert dns.ipv6_targets(SITE, None, world, world.now + 3, private_ok=True) == ("fd00::1",)
    world.secure = {AAAA: found("::", "fd00::2")}       # never "this computer"
    assert dns.ipv6_targets("other.example", None, world, world.now + 3, private_ok=True) == (
        "fd00::2",)


# ── Counts for diagnostics ───────────────────────────────────────────────────
def test_what_counts_as_secure_dns_answering(world):
    answered, failed = dns_state.secure_dns_counts()
    for answer in (V4, NXDOMAIN, SERVFAIL, None):
        world.secure = {A: answer}
        resolve(world, f"{RCODES.get(answer and answer[0])}.example")
    assert dns_state.secure_dns_counts() == (answered + 3, failed + 1)
    assert dns_state.secure_dns_failures() == 1
    world.routes = {}
    resolve(world, "unplugged.example")
    assert dns_state.secure_dns_counts() == (answered + 3, failed + 1)

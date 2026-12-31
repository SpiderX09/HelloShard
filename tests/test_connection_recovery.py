"""Real loopback TCP connections with deterministic resolver answers."""
import base64
import queue
import socket
import struct
import time

import pytest

from helloshard import dns, dns_rules, dns_secure, dns_state, proxy, routes


@pytest.fixture
def resolver(monkeypatch):
    dns_state.clear_caches()
    calls = []
    answers = {1: ["127.0.0.2"], 28: ["::1"]}

    def reply(host, path, **kwargs):
        assert host == "resolver.test"
        query = base64.urlsafe_b64decode(path.split("dns=")[-1] + "===")
        qtype = int.from_bytes(query[-4:-2], "big")
        calls.append(qtype)
        ips = answers[qtype]
        packet = struct.pack("!6H", 0, 0x8180, 1, len(ips), 0, 0) + query[12:]
        for ip in ips:
            raw = socket.inet_pton(socket.AF_INET if qtype == 1 else socket.AF_INET6, ip)
            packet += b"\xc0\x0c" + query[-4:] + struct.pack("!IH", 60, len(raw)) + raw
        return 200, packet

    monkeypatch.setattr(dns_secure, "_fragmented_https_get", reply)
    monkeypatch.setattr(routes, "family_usable", lambda family: True)
    yield calls, answers
    dns_state.clear_caches()


def connect(server):
    return proxy.connect_remote("service.test", server.getsockname()[1], True,
                                queue.Queue(), "https://resolver.test/q", private_ok=True)


def test_fast_primary_needs_no_extra_query(resolver):
    calls, answers = resolver
    answers[1] = ["127.0.0.1", "127.0.0.2"]
    with socket.create_server(("127.0.0.1", 0)) as server, connect(server) as sock:
        assert sock.getblocking()
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
    assert calls == [1]


def test_refusal_uses_cached_second_address(resolver, monkeypatch):
    calls, answers = resolver
    answers[1].append("127.0.0.1")
    monkeypatch.setattr(dns, "ipv6_available", lambda: False)
    with socket.create_server(("127.0.0.1", 0)) as server:
        for _ in range(2):
            with connect(server) as sock:
                assert sock.getpeername()[0] == "127.0.0.1"
    assert calls == [1]


@pytest.mark.parametrize("ipv4_route", [True, False])
def test_ipv6_after_ipv4_refusal_or_missing_route(resolver, monkeypatch, ipv4_route):
    calls, _ = resolver
    monkeypatch.setattr(routes, "family_usable", lambda f: ipv4_route or f == socket.AF_INET6)
    try:
        server = socket.create_server(("::1", 0), family=socket.AF_INET6)
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    with server:
        for _ in range(2):
            with connect(server) as sock:
                assert sock.getpeername()[0] == "::1"
    assert calls == [1, 28]


def test_stalled_primary_does_not_consume_whole_deadline(resolver, monkeypatch):
    _, answers = resolver
    answers[1].append("127.0.0.1")
    monkeypatch.setattr(dns, "ipv6_available", lambda: False)
    monkeypatch.setattr(proxy, "CONNECT_TIMEOUT", 2)
    # Fill the Linux accept queue so the next SYN receives no reply.
    with socket.create_server(("127.0.0.1", 0)) as server:
        addr = ("127.0.0.2", server.getsockname()[1])
        with socket.create_server(addr, backlog=0), socket.create_connection(addr, timeout=1):
            start = time.monotonic()
            with connect(server) as sock:
                assert sock.getpeername()[0] == "127.0.0.1"
                assert time.monotonic() - start < 1.8


def test_literal_and_hosts_entries_stay_pinned(resolver, monkeypatch):
    calls, _ = resolver
    monkeypatch.setattr(dns_rules, "hosts_names", lambda: {"local.test": "127.0.0.1"})
    for host in ("local.test", "127.0.0.1"):
        assert dns.connection_targets(host, True, queue.Queue(), None, False) == (
            ("127.0.0.1",), False)
    assert not calls

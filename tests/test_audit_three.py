"""Found by the third outside review: broken handshakes, names that lead into
the home network, and a full house of idle connections."""
from __future__ import annotations

import ipaddress
import queue
import socket
import ssl
import threading
import time

import pytest

from helloshard import (
    dns, dns_message, dns_rules, dns_secure, dns_state, learned, proxy, routes, server, shaping)
from test_cut_off import _server
from test_finder import SITE, _client_hello, _messages, certificate  # noqa: F401 (fixture)
from test_server_linux import proxy_adapter  # noqa: F401 (fixture)


# ── Automatic, when a reply leads to no secure connection ────────────────────
@pytest.fixture
def used(monkeypatch):
    methods, send = [], proxy.send_hello
    monkeypatch.setattr(proxy, "send_hello", lambda sock, hello, method, frag: (
        methods.append(method), send(sock, hello, method, frag))[1])
    return methods


def _through(port, memory, log=None):
    """A connection through Automatic, and the thread serving it."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        raw = socket.create_connection(listener.getsockname())
        client, _ = listener.accept()
    worker = threading.Thread(target=proxy.handle_client, daemon=True,
                              args=(client, False, 2, log or queue.Queue()),
                              kwargs={"shape": shaping.AUTO, "memory": memory})
    worker.start()
    raw.settimeout(10)
    raw.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % port)
    assert b"200" in raw.recv(4096)
    return raw, worker


def _tls_site(certificate, version=ssl.TLSVersion.TLSv1_3):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate / f"{SITE}.pem", certificate / f"{SITE}.key")
    context.maximum_version = version

    def handle(raw):
        try:
            with context.wrap_socket(raw, server_side=True) as conn:
                while data := conn.recv(4096):
                    conn.sendall(data)
        except OSError:
            pass
    return _server(handle)


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_a_forged_certificate_makes_way_for_the_next_method(certificate, tmp_path, used,
                                                            version):
    memory, log = learned.Learned(tmp_path / "l.json"), queue.Queue()
    port = _tls_site(certificate, version)
    for _again in range(5):
        raw, worker = _through(port, memory, log)
        with raw, pytest.raises(ssl.SSLCertVerificationError):
            ssl.create_default_context().wrap_socket(raw, server_hostname=SITE)
        worker.join(5)
        assert not worker.is_alive()
    assert used == [*learned.ORDER, learned.ORDER[0]]
    assert len(memory) == 0             # a filter's answer teaches nothing
    told = [text for level, text in _messages(log) if level == "WARNING"]
    assert "Another method comes first next time" in told[0]
    assert "no method leads to a secure connection" in told[3]


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_a_working_connection_keeps_its_method(certificate, tmp_path, used, version):
    memory = learned.Learned(tmp_path / "l.json")
    port = _tls_site(certificate, version)
    context = ssl.create_default_context(cafile=str(certificate / f"{SITE}.pem"))
    for _again in range(3):
        raw, worker = _through(port, memory)
        with context.wrap_socket(raw, server_hostname=SITE) as tls:
            tls.sendall(b"hello")
            assert tls.recv(9) == b"hello"
        worker.join(5)
    assert set(used) == {learned.ORDER[0]} and not memory._rejected


def test_a_method_after_which_the_site_hangs_up_is_not_repeated(certificate, tmp_path, used):
    """A filter that lets the site's first reply through, then cuts in."""
    replies = []

    def handle(conn):
        replies.append(conn.recv(65536))
        conn.sendall(b"\x16\x03\x03\x00\x01x")
        conn.close()

    memory = learned.Learned(tmp_path / "l.json")
    port = _server(handle)
    for _again in range(2):
        raw, worker = _through(port, memory)
        with raw:
            raw.sendall(_client_hello())
            try:
                while raw.recv(4096):
                    pass
            except ConnectionResetError:
                pass
        worker.join(5)
    assert used == list(learned.ORDER[:2])


def test_a_visitor_who_leaves_says_nothing_about_the_method(tmp_path, used):
    def handle(conn):
        conn.recv(65536)
        conn.sendall(b"\x16\x03\x03\x00\x01x")
        while conn.recv(4096):
            pass
        conn.close()

    memory = learned.Learned(tmp_path / "l.json")
    raw, worker = _through(_server(handle), memory)
    raw.sendall(_client_hello())
    assert raw.recv(4096)
    raw.close()
    worker.join(5)
    assert not memory._rejected


@pytest.mark.parametrize("data, expected", [
    (b"\x15\x03\x03\x00\x02\x02\x2a", True),                          # bad certificate
    (b"\x15\x03\x03\x00\x02\x01\x00", False),                         # just closing
    (b"\x17\x03\x03\x00\x13" + bytes(19), True),                      # encrypted
    (b"\x14\x03\x03\x00\x01\x01\x17\x03\x03\x00\x13" + bytes(19), True),
    (b"\x14\x03\x03\x00\x01\x01\x17\x03\x03\x00\x35" + bytes(53), False),  # Finished
    (b"\x16\x03\x03\x00\x46" + bytes(70), False),
    (b"\x14\x03\x03\x00\x01\x01", None), (b"\x17\x03", None)])
def test_a_refused_certificate_is_told_from_a_handshake(data, expected):
    assert proxy._refuses(data) is expected


def test_broken_methods_come_last_for_a_while(tmp_path):
    memory = learned.Learned(tmp_path / "l.json")
    first, second, third, _fourth = learned.ORDER

    def order(host="a.org"):
        return [method for method, _size in memory.order(host, 2)]

    assert memory.rejected("A.org", first, 2)
    assert order() == [second, third, _fourth, first]
    assert order("b.org") == list(learned.ORDER)
    memory.worked("a.org", first, 2)
    assert order() == list(learned.ORDER)
    memory.rejected("a.org", first, 2)
    memory._rejected = {key: at - learned.REJECTED_SECONDS - 1
                        for key, at in memory._rejected.items()}
    assert order() == list(learned.ORDER)
    memory.rejected("a.org", first, 2)
    memory.forget_failures()
    assert order() == list(learned.ORDER)


# ── Public names that lead into the home network ─────────────────────────────
@pytest.fixture
def answers(monkeypatch):
    dns_state.clear_caches()
    given = {}
    monkeypatch.setattr(routes, "skip_unroutable", lambda _: False)
    monkeypatch.setattr(dns_rules, "hosts_names", lambda: {"dev.example": "127.0.0.1"})
    monkeypatch.setattr(dns_secure, "doh_lookup", lambda host, qtype, *args, **kwargs: (
        dns_message.OK, (given["ips"], 600)))
    monkeypatch.setattr(dns.socket, "getaddrinfo", lambda *args, **kwargs: [
        (socket.AF_INET6 if ":" in ip else socket.AF_INET, 1, 6, "", (ip, 0))
        for ip in given["ips"]])
    yield given
    dns_state.clear_caches()


def _targets(host, secure=True, **kwargs):
    return dns.connection_targets(host, secure, queue.Queue(), None, False, **kwargs)[0]


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.9.9.9", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1",
    "169.254.169.254", "100.64.0.1", "100.127.255.254", "fd00::1", "fe80::1", "::ffff:192.168.1.1"])
def test_a_public_name_cannot_lead_to_a_private_address(answers, ip):
    answers["ips"] = (ip,)
    with pytest.raises(dns_rules.PrivateAddress, match="points to a private address"):
        _targets("evil.example")
    with pytest.raises(dns_rules.PrivateAddress):
        dns.resolve_doh("evil.example", True, queue.Queue())
    with pytest.raises(dns_rules.PrivateAddress):
        dns.ipv6_targets("evil.example", None, queue.Queue(), time.monotonic() + 5)
    # A home server whose owner lets it skip HelloShard.
    assert _targets("evil.example", private_ok=True) == (ip,)


@pytest.mark.parametrize("secure", [True, False])
def test_every_way_to_name_this_computer_is_refused(answers, secure):
    # Linux takes the unspecified address for this computer. A site could list
    # it behind its own and stop answering there, so that the next one is used.
    answers["ips"] = ("203.0.113.1", "0.0.0.0", "0.0.0.1", "::", "::ffff:0.0.0.0")
    assert _targets("evil.example", secure=secure) == ("203.0.113.1",)
    answers["ips"] = ("::ffff:0.0.0.0",)
    with pytest.raises(dns_rules.PrivateAddress):
        _targets("worse.example", secure=secure)
    with pytest.raises(dns_rules.PrivateAddress):
        dns.ipv6_targets("worse.example", None, queue.Queue(), time.monotonic() + 5)


@pytest.mark.parametrize("secure", [True, False])
@pytest.mark.parametrize("own", ["198.51.100.7", "2001:db8::7"])
def test_this_computers_own_public_address_is_refused(answers, monkeypatch, own, secure):
    # Programs that listen on every address answer there too.
    other = "2001:db8::8" if ":" in own else "198.51.100.8"

    class Probe:
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def connect(self, address): self.peer = address[0]
        def getsockname(self): return (own, 40000)

    monkeypatch.setattr(dns.socket, "socket", Probe)
    answers["ips"] = (other, own)
    assert _targets("evil.example", secure=secure) == (other,)
    answers["ips"] = (own,)
    with pytest.raises(dns_rules.PrivateAddress):
        _targets("worse.example", secure=secure)
    assert _targets("worse.example", secure=secure, private_ok=True) == (own,)


def test_this_computers_addresses_are_told_from_others():
    assert dns_rules._is_this_computer("127.0.0.1")
    assert not dns_rules._is_this_computer("192.0.2.55")
    assert not dns_rules._is_this_computer("2001:db8::55")


def test_devices_with_a_public_ipv6_address_are_refused(answers, monkeypatch):
    monkeypatch.setattr(dns_state.networks, "ipv6_neighbours",
                        lambda: (ipaddress.ip_network("2001:db8:0:1::/64"),))
    answers["ips"] = ("2001:db8:0:1::20", "2001:db8:0:2::20")
    assert _targets("mixed.example") == ("2001:db8:0:2::20",)
    answers["ips"] = ("2001:db8:0:1::20",)
    with pytest.raises(dns_rules.PrivateAddress):
        _targets("evil.example")
    assert _targets("evil.example", private_ok=True) == ("2001:db8:0:1::20",)
    assert _targets("printer.hotel.example", secure=False) == ("2001:db8:0:1::20",)


def test_private_addresses_behind_nat64_are_refused(answers):
    answers["ips"] = ("64:ff9b::c0a8:105", "64:ff9b::808:808")
    assert _targets("mixed.example") == ("64:ff9b::808:808",)


def test_public_addresses_and_local_names_are_unaffected(answers):
    answers["ips"] = ("192.168.1.5", "8.8.8.8", "172.32.0.1", "100.63.0.1", "100.128.0.1")
    assert _targets("mixed.example") == ("8.8.8.8", "172.32.0.1", "100.63.0.1", "100.128.0.1")
    assert _targets("nas.lan")[0] == "192.168.1.5"
    assert _targets("dev.example") == ("127.0.0.1",)
    assert _targets("192.168.1.5") == ("192.168.1.5",)


def test_the_networks_own_dns_may_name_its_devices_but_not_this_computer(answers):
    answers["ips"] = ("10.0.0.1",)          # such as a hotel's sign-in page
    assert _targets("login.hotel.example", secure=False) == ("10.0.0.1",)
    answers["ips"] = ("127.0.0.1",)
    with pytest.raises(dns_rules.PrivateAddress):
        _targets("evil.example", secure=False)
    assert _targets("dev.example", secure=False) == ("127.0.0.1",)


@pytest.mark.parametrize("request_line", ["CONNECT home.example:{port}",
                                          "GET http://home.example:{port}/"])
@pytest.mark.parametrize("skipped", [False, True])
def test_the_proxy_refuses_unless_the_site_skips_helloshard(answers, request_line, skipped):
    answers["ips"] = ("127.0.0.1",)
    log = queue.Queue()
    with socket.create_server(("127.0.0.1", 0)) as site:
        site.settimeout(2 if skipped else 0.3)
        browser, client = socket.socketpair()
        with browser:
            port = site.getsockname()[1]
            browser.sendall(f"{request_line.format(port=port)} HTTP/1.1\r\n\r\n".encode())
            threading.Thread(target=proxy.handle_client, args=(client, True, 2, log),
                             kwargs={"skip": lambda host: skipped}, daemon=True).start()
            if skipped:
                site.accept()[0].close()
            else:
                browser.settimeout(5)
                assert b"502" in browser.recv(4096)
                with pytest.raises(TimeoutError):
                    site.accept()
                assert any(level == "WARNING" and "private address" in text
                           for level, text in _messages(log))


# ── A full house of idle connections ─────────────────────────────────────────
def test_an_idle_connection_makes_room_but_a_busy_one_does_not(monkeypatch, proxy_adapter):
    monkeypatch.setattr(server, "MAX_CONNECTIONS", 3)
    monkeypatch.setattr(server, "_IDLE_ENOUGH", 1.0)
    monkeypatch.setattr(server, "_SLOT_WAIT", 0.1)

    def echo(client, *args, track=None, **kwargs):
        with client:
            try:
                while data := client.recv(100):
                    client.sendall(data)
            except OSError:
                pass

    monkeypatch.setattr(server, "handle_client", echo)
    app = server.ProxyServer()
    app.start(0, 2, False)

    def connect():
        sock = socket.create_connection(("127.0.0.1", app.port))
        sock.settimeout(0.3)
        sock.sendall(b"x")
        return sock

    held = []
    try:
        for _place in range(3):
            held.append(connect())
            assert held[-1].recv(1) == b"x"
        held.append(connect())
        with pytest.raises(TimeoutError):   # none has been idle for long yet
            held[-1].recv(1)
        deadline = time.monotonic() + 8
        served = False
        while not served and time.monotonic() < deadline:
            for busy in held[1:3]:
                busy.sendall(b"y")
                assert busy.recv(1) == b"y"
            try:
                served = held[-1].recv(1) == b"x"
            except TimeoutError:
                pass
        assert served
        assert held[0].recv(1) == b""       # the idle one was ended
        for busy in held[1:3]:
            busy.sendall(b"z")
            assert busy.recv(1) == b"z"
        assert app.connections == (3, 4)
    finally:
        for sock in held:
            sock.close()
        app.stop()

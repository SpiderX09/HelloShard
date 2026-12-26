"""Exercise the actual TLS transport against a private test resolver."""
import http.client
import io
import shutil
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from helloshard import dns, doh, shaping


@pytest.fixture
def resolver(tmp_path, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=resolver.test", "-addext",
                    "subjectAltName=DNS:resolver.test", "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    monkeypatch.setattr(doh, "_doh_ssl_ctx", ssl.create_default_context(cafile=cert))
    clients = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            clients.append(self.client_address)
            self.send_response(200)
            self.send_header("Content-Length", "4")
            if self.path == "/close":
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"test")
            if self.path == "/stale":
                self.close_connection = True

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def query(path="/q", profile="one", name="resolver.test"):
            return doh.get("127.0.0.1", path, {}, 3, tls_hostname=name,
                           host_header=name, port=server.server_port, endpoint=profile)

        try:
            query.tls, query.port = context, server.server_port
            yield query, clients
        finally:
            doh.close_idle()
            server.shutdown()
            thread.join()


def test_reuse_and_isolation(resolver):
    query, clients = resolver
    assert query("/first") == query("/second") == (200, b"test")
    assert clients[0] == clients[1]
    query(profile="two")
    assert clients[-1] != clients[0]
    dns.clear_caches()
    query()
    assert clients[-1] != clients[0]
    with pytest.raises(ssl.SSLCertVerificationError):
        query(name="other.test")


def test_a_second_client_hello_is_split_too(resolver, monkeypatch):
    """A resolver that does not take the first key offered asks for another."""
    query, _clients = resolver
    query.tls.set_ecdh_curve("secp384r1")
    split, real = [], shaping.send_hello
    monkeypatch.setattr(shaping, "send_hello", lambda sock, hello, *rest: (
        split.append(hello), real(sock, hello, *rest)))
    assert query() == (200, b"test")
    assert len(split) == 2 and all(b"resolver.test" in hello for hello in split)


def test_reconnect_after_explicit_or_unannounced_close(resolver):
    query, clients = resolver
    for path in ("/close", "/stale", "/q"):
        assert query(path) == (200, b"test")
    assert len(set(clients)) == 3


def test_no_recycling_when_busy_or_stopped(resolver):
    query, clients = resolver
    query()
    (key, first), = doh._idle
    conn, generation = doh._take(key)
    try:
        assert conn is first
        query()
        assert clients[0] != clients[1]
        doh.close_idle()
        assert not doh._save(key, conn, generation)
    finally:
        conn.close()


def test_expiry_closes_socket(resolver, monkeypatch):
    query, _ = resolver
    monkeypatch.setattr(doh, "_MAX_AGE", 1.0)
    query()
    (_, conn), = doh._idle
    conn.timer.join(timeout=3)
    assert conn.sock.fileno() == -1
    assert doh._idle == []


def test_several_spares_are_kept_but_not_without_limit(resolver):
    query, clients = resolver
    with ThreadPoolExecutor(8) as pool:
        for path in range(8):
            pool.submit(query, f"/{path}")
    kept = [conn for _key, conn in doh._idle]
    assert 1 <= len(kept) <= doh._MAX_IDLE
    before = set(clients)
    query()
    assert clients[-1] in before
    # Another resolver's connections take the place of the oldest.
    for number in range(doh._MAX_IDLE):
        query(profile=f"p{number}")
    assert len(doh._idle) == doh._MAX_IDLE
    assert all(conn.sock.fileno() == -1 for conn in kept)


def test_a_kept_connection_that_went_silent_leaves_time_for_a_new_one(resolver, monkeypatch):
    query, clients = resolver
    query()
    (_, conn), = doh._idle
    ours, _silent = socket.socketpair()
    conn.sock.close()
    conn.sock = ours
    assert query() == (200, b"test")
    assert len(set(clients)) == 2
    _silent.close()


def test_a_resolver_address_that_never_answers_does_not_use_up_the_time(monkeypatch):
    doh.close_idle()
    with socket.create_server(("127.0.0.1", 0)) as server, \
            socket.socket() as full:
        port = server.getsockname()[1]
        # A listener whose queue is full: further connections get no answer.
        full.bind(("127.0.0.2", port))
        full.listen(0)
        fillers = []
        for _ in range(3):
            filler = socket.socket()
            filler.setblocking(False)
            filler.connect_ex(("127.0.0.2", port))
            fillers.append(filler)
        monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
            for ip in ("127.0.0.2", "127.0.0.1")])
        try:
            for longest in (1.5, 0.3):      # the one that worked goes first next time
                began = time.monotonic()
                with doh._connect("resolver.test", port,
                                  lambda: began + 2 - time.monotonic()) as sock:
                    assert sock.getpeername()[0] == "127.0.0.1"
                assert time.monotonic() - began < longest
        finally:
            for filler in fillers:
                filler.close()
            doh.close_idle()


def test_a_new_network_need_not_name_the_resolver_first(resolver, monkeypatch):
    """Its DNS can take seconds to answer. The certificate still decides."""
    query, clients = resolver
    monkeypatch.setattr(doh, "_verified", {})
    looked_up, address = [], ["127.0.0.1"]

    def system_dns(host, port, *_args, **_kwargs):
        looked_up.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address[0], port))]

    monkeypatch.setattr(socket, "getaddrinfo", system_dns)

    def ask(name="resolver.test"):
        return doh.get("dns.test", "/q", {}, 3, tls_hostname=name, host_header=name,
                       port=query.port, endpoint="named")

    try:
        assert ask() == (200, b"test") and len(looked_up) == 1
        doh.close_idle()                        # another network
        assert ask() == (200, b"test") and len(looked_up) == 1
        # Nobody else can take over that address, and it is then forgotten.
        doh.close_idle()
        with pytest.raises(ssl.SSLCertVerificationError):
            ask("other.test")
        assert ask() == (200, b"test") and len(looked_up) == 2
        # Nor is an address kept that stopped answering.
        doh.close_idle()
        entry, until = doh._verified[("dns.test", query.port)]
        doh._verified[("dns.test", query.port)] = (
            (*entry[:3], ("127.0.0.9", entry[3][1])), until)
        assert ask() == (200, b"test") and len(looked_up) == 3
        assert doh._verified[("dns.test", query.port)][0][3][0] == "127.0.0.1"
    finally:
        doh.close_idle()


def _ask(host, port, timeout):
    return doh.get(host, "/q", {}, timeout, tls_hostname=host, host_header=host,
                   port=port, endpoint="stuck")


def test_a_network_change_ends_requests_under_way():
    """Or their threads and open files pile up while a network flaps."""
    with socket.create_server(("127.0.0.1", 0)) as silent, ThreadPoolExecutor(8) as pool:
        waiting = [pool.submit(_ask, "127.0.0.1", silent.getsockname()[1], 20)
                   for _ in range(8)]
        accepted = [silent.accept()[0] for _ in range(8)]
        began = time.monotonic()
        doh.close_idle()
        for request in waiting:
            with pytest.raises(OSError):
                request.result(timeout=5)
        assert time.monotonic() - began < 2
        for sock in accepted:
            sock.close()


def test_a_silent_system_dns_holds_up_one_thread_and_only_for_the_time_allowed(monkeypatch):
    monkeypatch.setattr(doh, "_verified", {})
    release, asked = threading.Event(), []

    def silent(host, *_args, **_kwargs):
        asked.append(host)
        release.wait(10)
        raise socket.gaierror(socket.EAI_AGAIN, "no answer")

    monkeypatch.setattr(socket, "getaddrinfo", silent)
    doh.close_idle()
    try:
        with ThreadPoolExecutor(6) as pool:
            began = time.monotonic()
            for request in [pool.submit(_ask, "dns.test", 443, 0.5) for _ in range(6)]:
                with pytest.raises(TimeoutError):
                    request.result(timeout=5)
            assert time.monotonic() - began < 2 and asked == ["dns.test"]
            waiting = pool.submit(_ask, "dns.test", 443, 20)
            time.sleep(0.2)
            doh.close_idle()                    # another network: do not wait for the old one
            with pytest.raises(OSError):
                waiting.result(timeout=2)
    finally:
        release.set()
        doh.close_idle()


@pytest.mark.parametrize("framing", [
    b"Content-Length: 8\r\n\r\nshort",
    b"Content-Length: 65536\r\n\r\n",
    b"Content-Length: 1\r\nContent-Length: 2\r\n\r\nx",
    b"Transfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n",
    b"Transfer-Encoding: chunked\r\n\r\n4\r\nxy",
])
def test_bad_response_cannot_be_reused(framing):
    class Response:
        def makefile(self, mode):
            return io.BytesIO(b"HTTP/1.1 200 OK\r\n" + framing)

    with pytest.raises((ValueError, http.client.HTTPException)):
        doh._read_response(Response())

"""Exercise the actual TLS transport against a private test resolver."""
import http.client
import io
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from helloshard import dns, doh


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


def test_reconnect_after_explicit_or_unannounced_close(resolver):
    query, clients = resolver
    for path in ("/close", "/stale", "/q"):
        assert query(path) == (200, b"test")
    assert len(set(clients)) == 3


def test_no_recycling_when_busy_or_stopped(resolver):
    query, clients = resolver
    query()
    key, first = doh._idle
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
    _, conn = doh._idle
    conn.timer.join(timeout=3)
    assert conn.sock.fileno() == -1
    assert doh._idle is None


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

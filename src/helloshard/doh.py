"""Verified DNS-over-HTTPS with fragmented TLS and short-lived HTTP/1.1 reuse."""
from __future__ import annotations

import http.client
import io
import socket
import ssl
import threading
import time

from helloshard.config import _DOH_FRAGMENT_SIZE

_doh_ssl_ctx = ssl.create_default_context()
try:
    _doh_ssl_ctx.set_alpn_protocols(["http/1.1"])
except (NotImplementedError, AttributeError):
    pass
# Pin the TLS floor explicitly. create_default_context() already defaults to
# 1.2, but stating it removes the version-dependent ambiguity across Python
# builds. The floor stays at 1.2 (not 1.3) so the handshake still completes
# through TLS-MITM appliances that lack 1.3 support; 1.3 is still offered and
# used whenever the path allows it.
_doh_ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2


def _send_segmented(sock, data, seg_size):
    """Write the TLS ClientHello in small pieces with TCP_NODELAY on."""
    if seg_size < 1:
        seg_size = 1
    off, n = 0, len(data)
    while off < n:
        end = min(off + seg_size, n)
        chunk_off = off
        while chunk_off < end:
            sent = sock.send(data[chunk_off:end])
            if sent == 0:
                raise OSError("socket closed during segmented send")
            chunk_off += sent
        off = end


_MAX_AGE = 10.0  # absolute lifetime, even when lookups are continuous
_MAX_BODY = 65535  # maximum DNS message length


class _Reader(io.RawIOBase):
    """Give HTTPResponse a file view without handing it the underlying socket."""

    def __init__(self, connection):
        self.connection = connection

    def readable(self):
        return True

    def readinto(self, buf):
        return self.connection.exchange(self.connection.tls.read, len(buf), buf, reading=True)


class _Connection:
    def __init__(self, host, port, hostname, deadline):
        self.deadline = deadline
        self.expires = time.monotonic() + _MAX_AGE
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = _doh_ssl_ctx.wrap_bio(self.incoming, self.outgoing,
                                         server_hostname=hostname)
        self.timer = None
        self.first = True
        self.sock = socket.create_connection((host, port), timeout=self.remaining())
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.exchange(self.tls.do_handshake)
        except BaseException:
            self.sock.close()
            raise

    def remaining(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("DoH request timed out")
        return left

    def makefile(self, mode):
        return io.BufferedReader(_Reader(self))

    def flush(self):
        data = self.outgoing.read()
        if not data:
            return
        self.sock.settimeout(self.remaining())
        if self.first:
            _send_segmented(self.sock, data, _DOH_FRAGMENT_SIZE)
            self.first = False
        else:
            self.sock.sendall(data)

    def exchange(self, operation, *args, reading=False):
        """Drive a TLS operation, including any traffic it needs in reverse."""
        while True:
            try:
                result = operation(*args)
            except ssl.SSLWantWriteError:
                self.flush()
            except ssl.SSLWantReadError:
                self.flush()
                self.sock.settimeout(self.remaining())
                data = self.sock.recv(16384)
                if not data:
                    if reading:
                        return 0
                    raise OSError("EOF during TLS exchange")
                self.incoming.write(data)
            else:
                self.flush()
                return result

    def close(self):
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        self.sock.close()

    def request(self, data, deadline):
        self.deadline = deadline
        while data:
            sent = self.exchange(self.tls.write, data)
            data = data[sent:]
        return _read_response(self)


def _read_response(connection):
    # Only reuse a fully framed reply. A short read must never count as a
    # complete DNS answer or leave data for the following lookup.
    with http.client.HTTPResponse(connection) as reply:
        reply.begin()
        lengths = reply.headers.get_all("Content-Length", [])
        encodings = reply.headers.get_all("Transfer-Encoding", [])
        if (len(lengths) > 1 or len(encodings) > 1 or
                (encodings and (lengths or not reply.chunked)) or
                (lengths and not lengths[0].strip().isdecimal())):
            raise ValueError("Invalid DoH response framing")
        length = reply.length
        if length is not None and length > _MAX_BODY:
            raise ValueError("Oversized DoH response")
        body = reply.read(_MAX_BODY + 1)
        if len(body) > _MAX_BODY or (length is not None and len(body) != length):
            raise ValueError("Invalid DoH response length")
        reusable = (reply.status == 200 and not reply.will_close and
                    (reply.chunked or length is not None))
        return reply.status, body, reusable


# A single spare connection. Concurrent lookups never wait for a busy socket.
# Clearing the slot invalidates outstanding loans across a stop or restart.
_lock = threading.Lock()
_idle = None
_generation = 0


def close_idle():
    global _idle, _generation
    with _lock:
        _generation += 1
        if _idle:
            _idle[1].close()
            _idle = None


def _take(key):
    global _idle
    with _lock:
        if _idle and _idle[0] == key:
            _, conn = _idle
            _idle = None
            if time.monotonic() < conn.expires:
                return conn, _generation
            conn.close()
        return None, _generation


def _expire(conn):
    global _idle
    with _lock:
        if _idle and _idle[1] is conn:
            conn.close()
            _idle = None


def _save(key, conn, generation):
    global _idle
    with _lock:
        left = conn.expires - time.monotonic()
        if _idle or generation != _generation or left <= 0:
            return False
        if conn.timer is None:
            conn.timer = threading.Timer(left, _expire, args=(conn,))
            conn.timer.daemon = True
            conn.timer.start()
        _idle = key, conn
        return True


def get(server_host, path_with_query, headers, timeout, *, tls_hostname,
        host_header, port, endpoint):
    """Retry a stale connection once, within the original request budget."""
    deadline = time.monotonic() + timeout
    host = host_header if port == 443 else f"{host_header}:{port}"
    lines = [f"GET {path_with_query} HTTP/1.1", f"Host: {host}"]
    lines.extend(f"{k}: {v}" for k, v in headers.items())
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")

    # Include the resolver path and profile, never the queried site.
    key = (endpoint, server_host, port, tls_hostname, host_header)
    conn, generation = _take(key)
    while True:
        reused = conn is not None
        if not reused:
            conn = _Connection(server_host, port, tls_hostname, deadline)
        try:
            status, body, reusable = conn.request(request, deadline)
            if reusable and _save(key, conn, generation):
                conn = None
            return status, body
        except (OSError, http.client.HTTPException):
            if not reused or time.monotonic() >= deadline:
                raise
        finally:
            if conn is not None:
                conn.close()
        conn = None

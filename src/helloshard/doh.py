"""Verified DNS-over-HTTPS with fragmented TLS and short-lived HTTP/1.1 reuse."""
from __future__ import annotations

import contextlib
import http.client
import io
import ipaddress
import socket
import ssl
import threading
import time
import weakref
from collections import defaultdict, deque
from concurrent.futures import Future, InvalidStateError
from concurrent.futures import TimeoutError as FutureTimeout
from itertools import zip_longest

from helloshard.config import _DOH_FRAGMENT_SIZE
from helloshard.shaping import PIECES, send_handshake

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


# Absolute lifetime, even when lookups are continuous. The built-in resolvers
# keep an idle connection for about a minute or longer.
_MAX_AGE = 45.0
_MAX_IDLE = 12     # spare connections kept, for pages that look up many names
_MAX_BODY = 65535  # maximum DNS message length


# The address that last worked, per resolver, so one that is down is not tried
# first every time.
_good_address = {}


# Where a named resolver last proved who it is, and until when to go there
# without asking the network's DNS first. Unlike the above it outlives a network
# change: the DNS of a new network can take seconds to answer.
_verified = {}
_VERIFIED_FOR = 3600.0


# Every socket in use. After a network change nobody waits for their answers.
_live = weakref.WeakSet()


def _socket(family, kind, proto):
    sock = socket.socket(family, kind, proto)
    with _lock:
        _live.add(sock)
    return sock


# Names being looked up: one thread per name and network, however many wait. The
# system's own lookup has no time limit and cannot be stopped.
_finding = {}


def _find(host, port, remaining):
    if _is_address(host):
        return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    with _lock:
        key = (_generation, host, port)
        found = _finding.get(key)
        if found is None:
            found = Future()
            threading.Thread(target=_look_up, args=(key, found), name="resolver address",
                             daemon=True).start()
            _finding[key] = found
    try:
        return found.result(timeout=remaining())
    except FutureTimeout:
        raise TimeoutError(f"No address for {host} in time") from None


def _look_up(key, found):
    result = error = None
    try:
        result = socket.getaddrinfo(*key[1:], type=socket.SOCK_STREAM)
    except Exception as exc:
        error = exc
    with _lock:
        _finding.pop(key, None)
    with contextlib.suppress(InvalidStateError):    # the network changed meanwhile
        if error is not None:
            found.set_exception(error)
        else:
            found.set_result(result)


def _connect_again(host, port, remaining):
    """A connection to the address that last proved to be this resolver, or
    None. Its certificate is checked as always."""
    with _lock:
        generation = _generation
        entry, until = _verified.get((host, port), (None, 0.0))
    if entry is None or time.monotonic() >= until:
        return None
    family, kind, proto, address = entry
    sock = None
    try:
        sock = _socket(family, kind, proto)
        sock.settimeout(remaining() / 2)        # the rest is for looking it up
        sock.connect(address)
        return sock
    except OSError as exc:
        if sock is not None:
            sock.close()
        if isinstance(exc, (TimeoutError, ConnectionError)):
            _forget_address(host, port, generation)
        return None


def _forget_address(host, port, generation):
    """Look the resolver up again next time. A failure from before a network
    change says nothing about its address."""
    with _lock:
        if generation == _generation:
            _verified.pop((host, port), None)


def _remember_address(host, port, sock):
    with contextlib.suppress(OSError), _lock:
        _verified[(host, port)] = ((sock.family, sock.type, sock.proto, sock.getpeername()),
                                   time.monotonic() + _VERIFIED_FOR)


def _is_address(host):
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(host)
        return True
    return False


def _connect(host, port, remaining):
    """Connect to a resolver, sharing the time left between its addresses, so
    one that never answers cannot use it all up."""
    found = _find(host, port, remaining)
    families = [[entry for entry in found if entry[0] == family]
                for family in dict.fromkeys(entry[0] for entry in found)]
    order = [entry for group in zip_longest(*families) for entry in group if entry]
    good = _good_address.get((host, port))
    order.sort(key=lambda entry: entry[4] != good)
    error = OSError(f"No address for {host}")
    for index, (family, kind, proto, _name, address) in enumerate(order):
        sock = None
        try:
            sock = _socket(family, kind, proto)
            sock.settimeout(remaining() / (len(order) - index))
            sock.connect(address)
        except OSError as exc:
            error = exc
            if sock is not None:
                sock.close()
            continue
        _good_address[(host, port)] = address
        return sock
    raise error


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
        self.used = False         # has served a lookup or been a spare one: may have died
        self.greeting = True      # until the handshake is done
        named = not _is_address(host)
        generation = _generation
        again = _connect_again(host, port, self.remaining) if named else None
        self.sock = again or _connect(host, port, self.remaining)
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.exchange(self.tls.do_handshake)
            self.greeting = False
        except BaseException:
            self.sock.close()
            if again:
                _forget_address(host, port, generation)
            raise
        if named and not again:
            _remember_address(host, port, self.sock)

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
        if self.greeting:
            send_handshake(self.sock, data, PIECES, _DOH_FRAGMENT_SIZE,
                           ack_wait=min(1.0, self.remaining()))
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


# Spare connections, newest last. Clearing them invalidates outstanding loans
# across a stop or restart.
_lock = threading.Lock()
_idle = []
_generation = 0


# A new connection takes four round trips until its first answer, one in use only
# what is left of the current one. So a lookup that finds no spare one has one
# opened, and takes whichever is ready first. By generation and key: the lookups
# that wait, longest first, and since when connections are being opened for them.
_waiting = defaultdict(deque)
_opening = defaultdict(list)
_SOON = 0.5        # one that takes longer to open may be stuck: do not count on it


class _Wait(Future):
    """A lookup that waits for a connection until `deadline`."""

    def __init__(self, deadline):
        super().__init__()
        self.deadline = deadline
        self.asked = False        # one is being opened on its account


def close_idle():
    """Start afresh, as after a network change: close the spare connections and
    end the requests under way, whose threads would wait for nothing."""
    global _generation
    with _lock:
        _generation += 1
        for sock in list(_live):
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)     # its own thread closes it
        abandoned = [*_finding.values(), *(wait for line in _waiting.values() for wait in line)]
        _finding.clear()
        _waiting.clear()
        _opening.clear()
        for _key, conn in _idle:
            conn.close()
        _idle.clear()
        _good_address.clear()
    for found in abandoned:
        with contextlib.suppress(InvalidStateError):
            found.set_exception(ConnectionAbortedError("The network changed"))


def _take(key):
    with _lock:
        for index in range(len(_idle) - 1, -1, -1):
            if _idle[index][0] == key:
                _, conn = _idle.pop(index)
                if time.monotonic() < conn.expires:
                    return conn, _generation
                conn.close()
        return None, _generation


def _expire(conn):
    with _lock:
        for index, (_key, idle) in enumerate(_idle):
            if idle is conn:
                conn.close()
                del _idle[index]
                return


def _save(key, conn, generation):
    """Pass on a connection that a lookup is done with."""
    with _lock:
        conn.used = True
        return _give(key, conn, generation)


def _give(key, conn, generation):
    """To the lookup that has waited the longest, or keep it. Needs _lock."""
    left = conn.expires - time.monotonic()
    if generation != _generation or left <= 0:
        return False
    if line := _waiting.get((generation, key)):
        line.popleft().set_result(conn)
        return True
    conn.used = True
    if len(_idle) >= _MAX_IDLE:
        _idle.pop(0)[1].close()
    if conn.timer is None:
        conn.timer = threading.Timer(left, _expire, args=(conn,))
        conn.timer.daemon = True
        conn.timer.start()
    _idle.append((key, conn))
    return True


def _first_ready(key, generation, deadline, where):
    """A connection that another lookup is done with, or a new one."""
    place, wait, now = (generation, key), _Wait(deadline), time.monotonic()
    with _lock:
        if generation != _generation:
            raise ConnectionAbortedError("The network changed")
        _waiting[place].append(wait)
        # One opened for a lookup that has been served meanwhile will do.
        wait.asked = sum(now - since < _SOON for since in _opening[place]) < len(_waiting[place])
        if wait.asked:
            _opening[place].append(now)
    if wait.asked:
        try:
            threading.Thread(target=_open, args=(place, now, deadline, where),
                             name="secure DNS connection", daemon=True).start()
        except RuntimeError:            # no more threads: open it in this one
            _open(place, now, deadline, where)
    try:
        return wait.result(timeout=max(0, deadline - time.monotonic()))
    except FutureTimeout:
        with _lock:
            if not wait.done():
                with contextlib.suppress(ValueError):   # the network changed just now
                    _waiting[place].remove(wait)
                raise TimeoutError("DoH request timed out") from None
        return wait.result()            # it came at the last moment


def _open(place, since, deadline, where):
    """Open a connection for whoever waits by then. If that fails, so does one
    lookup that had one opened. One that only counted on it gets its own."""
    generation, key = place
    while deadline is not None:
        conn = error = None
        try:
            conn = _Connection(*where, deadline)
        except Exception as exc:
            error = exc
        deadline = None
        with _lock:
            kept = False
            if generation == _generation:
                _opening[place].remove(since)
                if conn is not None:
                    kept = _give(key, conn, generation)
                elif len(line := _waiting[place]) > len(_opening[place]):
                    wait = next((wait for wait in line if wait.asked), None)
                    if wait is not None:
                        line.remove(wait)
                        wait.set_exception(error)
                    else:
                        line[0].asked, deadline = True, line[0].deadline
                        since = time.monotonic()
                        _opening[place].append(since)
        if conn is not None and not kept:
            conn.close()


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
    where = (server_host, port, tls_hostname)
    conn, generation = _take(key)
    if conn is None:
        conn = _first_ready(key, generation, deadline, where)
    while True:
        reused = conn.used
        try:
            # A kept connection may have died unnoticed: leave time for a new one.
            now = time.monotonic()
            status, body, reusable = conn.request(
                request, now + (deadline - now) / 2 if reused else deadline)
            if reusable and _save(key, conn, generation):
                conn = None
            return status, body
        except (OSError, http.client.HTTPException):
            if (not reused or time.monotonic() >= deadline
                    or generation != _generation):
                raise
        finally:
            if conn is not None:
                conn.close()
        conn = _Connection(*where, deadline)

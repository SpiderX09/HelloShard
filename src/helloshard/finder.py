"""Find What Works: try each way of sending a blocked site's ClientHello.

Each attempt connects straight to the site, the way a browser would, and only
counts as working when the TLS handshake completes with a valid certificate
and the site returns HTTP 2xx or 3xx for HEAD /. Redirects are not followed.
"""
from __future__ import annotations

import queue
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass

from helloshard.dns import resolve_doh
from helloshard.i18n import _
from helloshard.shaping import PIECES, RECORDS, RECORDS_PIECES, SPLIT_NAME, describe, plan

DIRECT = -1          # configured DNS, no splitting
ORDINARY = -2        # no splitting, and the network's own DNS: no HelloShard at all
ATTEMPT_TIMEOUT = 8.0

# What to try, and which working one to recommend first: the lightest.
CANDIDATES = ((DIRECT, 0), (SPLIT_NAME, 2), (RECORDS, 2), (PIECES, 2),
              (RECORDS_PIECES, 2), (PIECES, 1))


def candidates(use_doh):
    """What a search tries. With secure DNS on, it also tries the way a
    browser connects without HelloShard, because the network's DNS may give
    another address than secure DNS does."""
    return ((ORDINARY, 0),) + CANDIDATES if use_doh else CANDIDATES


def label(method, frag, use_doh=True):
    """A row's name. With secure DNS off, sending the name whole is exactly
    how a browser connects without HelloShard."""
    if method == ORDINARY or (method == DIRECT and not use_doh):
        return _("Without HelloShard")
    if method == DIRECT:
        return _("Secure DNS only")
    return describe(method, frag)


# Why an attempt failed, from most to least telling.
DNS, UNREACHABLE, RESET, INTERCEPTED, TIMEOUT, TLS = (
    "dns", "unreachable", "reset", "intercepted", "timeout", "tls")
REFUSED, INVALID_HTTP, HTTP = "refused", "invalid-http", "http"

_HOSTNAME = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+"
                       r"[a-z][a-z0-9-]{0,61}[a-z0-9]")


def clean_site(text):
    """'https://Example.org/page' → 'example.org', or None if not a site."""
    site = text.strip().lower()
    site = re.sub(r"^[a-z][a-z0-9+.-]*://", "", site)
    site = re.split(r"[/?#]", site, maxsplit=1)[0].rsplit("@", 1)[-1]
    site = re.sub(r":443$", "", site).rstrip(".")
    return site if _HOSTNAME.fullmatch(site) else None


@dataclass
class Attempt:
    method: int
    frag: int
    ok: bool
    seconds: float
    problem: str = ""
    status: int = 0
    stage: str = ""  # Last phase reached, independent of the failure reason.

    @property
    def label(self):
        return label(self.method, self.frag)


def _context():
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    return context


def _http_status(read):
    """Only parse the status line. Bound the work even for many interim replies."""
    pending = bytearray()
    remaining = 16384
    while remaining:
        chunk = read(min(1024, remaining))
        if not chunk:
            break
        pending.extend(chunk)
        remaining -= len(chunk)
        while b"\r\n" in pending:
            line = pending.split(b"\r\n", 1)[0]
            match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?", line)
            if not match:
                return 0
            status = int(match[1])
            if status >= 200:
                return status
            # e.g. a 103 Early Hints block, possibly in the same TLS read.
            end = pending.find(b"\r\n\r\n")
            if end < 0:
                break
            del pending[:end + 4]
    return 0


def attempt(site, method, frag, address, port=443, context=None,
            timeout=ATTEMPT_TIMEOUT):
    """Try one method against an already resolved address."""
    began = time.monotonic()
    deadline = began + timeout
    stage = "tcp"

    def result(ok, problem="", status=0):
        return Attempt(method, frag, ok, time.monotonic() - began, problem, status, stage)

    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        return result(False, UNREACHABLE)
    try:
        try:
            sock.settimeout(timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.connect((address, port))
        except socket.timeout:
            return result(False, TIMEOUT)
        except ConnectionRefusedError:
            return result(False, REFUSED)
        except OSError:
            return result(False, UNREACHABLE)

        stage = "tls"
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        try:
            tls = (context or _context()).wrap_bio(incoming, outgoing, server_hostname=site)
        except (OSError, ValueError):
            return result(False, TLS)
        first = [True]

        def flush():
            data = outgoing.read()
            if not data:
                return
            if first[0] and method >= 0:
                size = 5 + int.from_bytes(data[3:5], "big")
                for piece in plan(data[:size], method, frag):
                    sock.sendall(piece)
                sock.sendall(data[size:])
            else:
                sock.sendall(data)
            first[0] = False

        def pull():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout()
            sock.settimeout(remaining)
            data = sock.recv(16384)
            if not data:
                raise ConnectionResetError("closed")
            incoming.write(data)

        def call(step):
            while True:
                try:
                    return step()
                except ssl.SSLWantReadError:
                    flush()
                    pull()

        try:
            call(tls.do_handshake)
            flush()
            stage = "http"
            call(lambda: tls.write(f"HEAD / HTTP/1.1\r\nHost: {site}\r\n"
                                   "Connection: close\r\n\r\n".encode()))
            flush()
            status = _http_status(lambda size: call(lambda: tls.read(size)))
        except ssl.SSLCertVerificationError:
            return result(False, INTERCEPTED)
        except socket.timeout:
            return result(False, TIMEOUT)
        except (ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
            return result(False, RESET)
        except (ssl.SSLError, OSError):
            return result(False, TLS)
        if not status:
            return result(False, INVALID_HTTP)
        return result(status < 400, "" if status < 400 else HTTP, status)
    finally:
        sock.close()


def _ordinary_address(site):
    """The address the network's own DNS gives, as a browser would get it."""
    return socket.getaddrinfo(site, 443, type=socket.SOCK_STREAM)[0][4][0]


def find(site, use_doh=True, doh_url=None, fallback=False, report=None,
         port=443, context=None, resolve=resolve_doh, ordinary=_ordinary_address):
    """Try every candidate at once and return the attempts, in candidates()
    order. `report(attempt)` is called from worker threads as each finishes.
    Raises OSError when the site's address cannot be found."""
    address = resolve(site, use_doh, queue.Queue(), custom_doh_url=doh_url or None,
                      allow_fallback=fallback)
    tries = candidates(use_doh)
    results = [None] * len(tries)

    def run(index, method, frag):
        if method == ORDINARY:
            try:
                where = ordinary(site)
            except OSError:
                results[index] = Attempt(method, frag, False, 0.0, DNS, stage="dns")
            else:
                results[index] = attempt(site, method, frag, where, port, context)
        else:
            results[index] = attempt(site, method, frag, address, port, context)
        if report is not None:
            report(results[index])

    threads = [threading.Thread(target=run, args=(i, m, f), daemon=True)
               for i, (m, f) in enumerate(tries)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def verdict(results):
    """Summarize observations without inferring why a connection failed."""
    plain = {a.method: a for a in results if a.method < 0}
    direct, outside = plain[DIRECT], plain.get(ORDINARY)
    methods = [a for a in results if a.method >= 0]
    # A valid HTTP refusal is not a transport failure. Do not teach
    # Automatic to switch methods in response to an access policy.
    # A rate limit on any probe is a reason to pause, even if another
    # probe got a usable response. Never recommend retrying around it.
    for row in results:
        if row.status == 429:
            return HTTP, row
    for row in (direct, outside):
        if row and row.status >= 400:
            return HTTP, row
    if direct.ok:
        if outside is None or outside.ok:
            return "direct", direct
        return "configured", direct
    working = [a for a in methods if a.ok]
    if working:
        return "found", working[0]
    if outside and outside.ok:
        return "ordinary-only", outside
    for row in methods:
        if row.status >= 400:
            return HTTP, row
    configured = [direct] + methods
    problems = [a.problem for a in configured]
    if INTERCEPTED in problems:
        return "intercepted", None
    if any(a.stage == "http" for a in configured):
        return "no-http", None
    if any(a.stage == "tls" and a.problem == TIMEOUT for a in configured):
        return "tls-timeout", None
    if all(p in (UNREACHABLE, REFUSED, TIMEOUT) for p in problems):
        return "unreachable", None
    return "no-luck", None

"""Find What Works: try each way of sending a blocked site's ClientHello.

Each attempt connects straight to the site, the way a browser would, and only
counts as working when the TLS handshake completes with a valid certificate,
the site returns HTTP 2xx or 3xx for its home page, and the page keeps coming:
some networks let a connection begin and cut it off after a few packets. Only
redirects within the site are followed.
"""
from __future__ import annotations

import queue
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, replace
from urllib.parse import urljoin, urlsplit

from helloshard.dns import resolve_doh
from helloshard.dns_secure import USER_AGENT
from helloshard.i18n import _
from helloshard.records import Records
from helloshard.skiplist import ascii_name
from helloshard.shaping import PIECES, RECORDS, RECORDS_PIECES, SPLIT_NAME, describe, send_handshake

DIRECT = -1          # configured DNS, no splitting
ORDINARY = -2        # no splitting, and the network's own DNS: no HelloShard at all
ATTEMPT_TIMEOUT = 8.0
ENOUGH = 65536           # bytes received that show a connection is not cut off early
STALL_TIMEOUT = 5.0      # silence in the middle of a page that means "cut off"
PAGE_TIMEOUT = 12.0      # longest download; a page still arriving then is fine
_MAX_REDIRECTS = 3
# Some filters are reported to freeze a site for two minutes after more than
# three connections less than about 0.4 s apart. The test must not cause that.
SPACING = 0.5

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
CUT_OFF = "cut-off"

_HOSTNAME = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+"
                       r"[a-z][a-z0-9-]{0,61}[a-z0-9]")


def clean_site(text):
    """'https://Example.org/page' → 'example.org', or None if not a site."""
    site = text.strip().lower()
    site = re.sub(r"^[a-z][a-z0-9+.-]*://", "", site)
    site = re.split(r"[/?#]", site, maxsplit=1)[0].rsplit("@", 1)[-1]
    site = re.sub(r":443$", "", site).rstrip(".")
    site = ascii_name(site)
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
    received: int = 0       # bytes from the site, encryption included
    location: str = ""      # where the site redirects to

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


def _split_reply(data):
    """(headers, body so far) of the final reply in `data`, past any interim
    ones, or None while its headers are incomplete."""
    while True:
        head, end, body = data.partition(b"\r\n\r\n")
        if not end:
            return None
        lines = head.split(b"\r\n")
        if not re.match(rb"HTTP/1\.[01] 1[0-9]{2}\b", lines[0]):
            break
        data = body
    headers = {}
    for line in lines[1:]:
        name, _colon, value = line.partition(b":")
        headers[name.strip().lower()] = value.strip()
    return headers, body


def _is_whole(reply, status):
    """Whether a reply from _split_reply has fully arrived. None when only the
    end of the connection can tell."""
    headers, body = reply
    if status in (204, 304):
        return True
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        return body.endswith(b"0\r\n\r\n")
    length = headers.get(b"content-length", b"")
    return len(body) >= int(length) if re.fullmatch(rb"[0-9]{1,18}", length) else None


def same_site_target(host, path, location):
    """(host, path) a redirect leads to, if that is on the same site, with or
    without "www.". None for anywhere else."""
    if not location or not re.fullmatch(r"[!-~]{1,2000}", location):
        return None
    try:
        url = urlsplit(urljoin(f"https://{host}{path}", location))
        target, port = (url.hostname or ""), url.port
    except ValueError:
        return None
    if (url.scheme != "https" or port not in (None, 443) or "@" in url.netloc
            or target.removeprefix("www.") != host.removeprefix("www.")):
        return None
    return target, (url.path or "/") + (f"?{url.query}" if url.query else "")


class _Closed(ConnectionResetError):
    """The site ended the connection in the ordinary way."""


def attempt(site, method, frag, address, port=443, context=None,
            timeout=None, path="/"):
    """Try one method against an already resolved address."""
    began = time.monotonic()
    timeout = ATTEMPT_TIMEOUT if timeout is None else timeout
    deadline = began + timeout
    stage = "tcp"
    records = Records()
    heard = began           # when the site last sent something

    def result(ok, problem="", status=0, location=""):
        return Attempt(method, frag, ok, time.monotonic() - began, problem, status, stage,
                       records.received, location)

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

        def flush():
            data = outgoing.read()
            if not data:
                return
            if stage == "tls" and method >= 0:
                send_handshake(sock, data, method, frag)
            else:
                sock.sendall(data)

        def pull():
            nonlocal heard
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout()
            sock.settimeout(remaining)
            data = sock.recv(16384)
            if not data:
                raise _Closed("closed")
            records.feed(data)
            heard = time.monotonic()
            incoming.write(data)

        def call(step):
            while True:
                try:
                    return step()
                except ssl.SSLWantReadError:
                    flush()
                    pull()

        page = bytearray()

        def read(size):
            data = call(lambda: tls.read(size))
            page.extend(data)
            return data

        def rest_of_page(status):
            """Download until the page ends or enough has arrived. Returns
            (whether it kept coming, where it redirects to)."""
            nonlocal deadline
            page_end = time.monotonic() + PAGE_TIMEOUT
            reply = None
            try:
                while records.received < ENOUGH:
                    reply = _split_reply(bytes(page))
                    if reply and _is_whole(reply, status):
                        break
                    deadline = min(time.monotonic() + STALL_TIMEOUT, page_end)
                    if not read(16384):
                        raise _Closed("closed")
            except socket.timeout:
                if time.monotonic() - heard >= STALL_TIMEOUT:
                    return False, ""
            except (_Closed, ssl.SSLEOFError, ssl.SSLZeroReturnError):
                if reply is None or _is_whole(reply, status) is False:
                    return False, ""
            except (ssl.SSLError, OSError):
                return False, ""
            where = reply[0].get(b"location", b"") if reply and 300 <= status < 400 else b""
            return True, where.decode("ascii", "replace")

        try:
            call(tls.do_handshake)
            flush()
            stage = "http"
            call(lambda: tls.write(f"GET {path} HTTP/1.1\r\nHost: {site}\r\n"
                                   # Say honestly which program is asking. Some sites,
                                   # such as Wikipedia, still refuse automated requests.
                                   f"User-Agent: {USER_AGENT}\r\n"
                                   "Connection: close\r\n\r\n".encode()))
            flush()
            status = _http_status(read)
        except ssl.SSLCertVerificationError:
            return result(False, INTERCEPTED)
        except socket.timeout:
            # Pieces still trickling in mean a slow connection, not a cut one.
            stopped = records.partial and time.monotonic() - heard > 1
            return result(False, CUT_OFF if stopped else TIMEOUT)
        except (ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
            return result(False, CUT_OFF if records.partial else RESET)
        except (ssl.SSLError, OSError):
            return result(False, TLS)
        if not status:
            return result(False, INVALID_HTTP)
        if status >= 400:
            return result(False, HTTP, status)
        stage = "page"
        complete, location = rest_of_page(status)
        return result(complete, "" if complete else CUT_OFF, status, location)
    finally:
        sock.close()


def _ordinary_address(site):
    """The address the network's own DNS gives, as a browser would get it."""
    return socket.getaddrinfo(site, 443, type=socket.SOCK_STREAM)[0][4][0]


class NetworkChanged(Exception):
    """A comparison across different connections has no useful verdict."""


def find(site, use_doh=True, doh_url=None, fallback=False, report=None,
         port=443, context=None, resolve=resolve_doh, ordinary=_ordinary_address,
         current=None):
    """Try every candidate, starting them one shortly after another, and
    return the attempts, in candidates() order. `report(attempt)` is called from worker threads as each finishes.
    Raises OSError for address failures or NetworkChanged if the test is stale."""
    def check_network():
        if current is not None and not current():
            raise NetworkChanged()

    check_network()
    address = resolve(site, use_doh, queue.Queue(), custom_doh_url=doh_url or None,
                      allow_fallback=fallback)
    check_network()
    tries = candidates(use_doh)

    def look_up(host, method):
        check_network()
        if method == ORDINARY:
            return ordinary(host)
        if host == site:
            return address
        return resolve(host, use_doh, queue.Queue(), custom_doh_url=doh_url or None,
                       allow_fallback=fallback)

    turn = threading.Lock()
    next_start = 0.0

    def spaced(*args, **kwargs):
        """attempt(), but no sooner than SPACING after the one before."""
        nonlocal next_start
        with turn:
            check_network()
            time.sleep(max(0, next_start - time.monotonic()))
            check_network()
            next_start = time.monotonic() + SPACING
        return attempt(*args, **kwargs)

    def follow(result, where):
        """Go on to the page itself when the home address only redirects to
        it, as a browser would: a redirect is too short to be cut off."""
        host, path = site, "/"
        for _hop in range(_MAX_REDIRECTS):
            target = same_site_target(host, path, result.location) if result.ok else None
            if target is None or target == (host, path):
                break
            try:
                where = where if target[0] == host else look_up(target[0], result.method)
            except OSError:
                break
            host, path = target
            after = spaced(host, result.method, result.frag, where, port, context, path=path)
            result = replace(after, seconds=result.seconds + after.seconds)
        return result

    results = [None] * len(tries)

    def probe(method, frag):
        try:
            where = look_up(site, method)
        except OSError:
            return Attempt(method, frag, False, 0.0, DNS, stage="dns")
        return follow(spaced(site, method, frag, where, port, context), where)

    interrupted = threading.Event()

    def run(index, method, frag):
        try:
            results[index] = probe(method, frag)
            check_network()
        except NetworkChanged:
            interrupted.set()
            return
        if report is not None:
            report(results[index])

    threads = [threading.Thread(target=run, args=(i, m, f), daemon=True)
               for i, (m, f) in enumerate(tries)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    check_network()
    if interrupted.is_set():
        raise NetworkChanged()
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
    configured = [direct] + methods
    for row in configured:
        if row.problem == CUT_OFF:
            return CUT_OFF, row
    for row in methods:
        if row.status >= 400:
            return HTTP, row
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

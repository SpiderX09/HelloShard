"""Per-connection handling: connect to the remote, fragment the ClientHello,
relay bytes, and parse the HTTP/CONNECT request line.

Requests addressed to HelloShard itself are answered here and never proxied. A
proxy request aimed back at HelloShard's own port is refused with 508 instead of
connecting HelloShard to itself.
"""
from __future__ import annotations

import errno
import ipaddress
import os
import select
import socket
import threading
import time
from concurrent.futures import Future

from helloshard.config import (
    BUFFER, CLIENT_HELLO_TIMEOUT, CONNECT_TIMEOUT, HALF_CLOSE_TIMEOUT,
    REPLY_LIMIT, REQUEST_HEADER_TIMEOUT, RETRY_LIMIT, STALL_WAIT, UNACKED_TIMEOUT,
    _HOP_BY_HOP,
)
from helloshard import dns, events, shaping
from helloshard.records import Records
from helloshard.shaping import (
    AUTO, PIECES, before_hello, is_client_hello, send_hello,
)

_POLL_SECONDS = 15.0

_NOT_FOUND = (b"HTTP/1.1 404 Not Found\r\n"
              b"Content-Length: 0\r\nConnection: close\r\n\r\n")
_BAD_GATEWAY = (b"HTTP/1.1 502 Bad Gateway\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n")
_LOOP_DETECTED = (b"HTTP/1.1 508 Loop Detected\r\n"
                  b"Content-Length: 0\r\nConnection: close\r\n\r\n")


def _enable_keepalive(sock):
    """Turn on TCP keepalive on a remote socket.

    After connect() the socket is switched to blocking (settimeout(None)) and
    the relay loop sits in recv(). If the peer vanishes without a FIN/RST
    (laptop sleep, Wi-Fi change, NAT idle-timeout) that recv() blocks forever
    and leaks the handler plus its two relay threads. Keepalive lets the OS
    detect the dead peer so recv() raises and the threads unwind.
    """
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        # Linux otherwise waits two hours before sending the first probe.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 4)
        # Keepalive never runs while sent data waits for an answer. Linux then
        # keeps resending for about 15 minutes, and the browser waits with it.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT,
                        int(UNACKED_TIMEOUT * 1000))
    except OSError:
        return


_CONNECT_DELAY = 0.25
_MAX_PENDING_CONNECTS = 3
_ENCRYPTED_ALERT = 19       # level, description, record type and a 16-byte tag
_REUSE_WAIT = 1.0            # how long a reply may pause once the client asked for more
_CUT_SOON = 3.0             # a site that hangs up later was only left unused
_lookup_slots = threading.BoundedSemaphore(8)


def _start_ipv6(host, url, log_q, deadline, private_ok):
    # Never hold up a successful TCP handshake while waiting for secure DNS.
    if not _lookup_slots.acquire(False):
        return None
    result = Future()

    def lookup():
        try:
            result.set_result(dns.ipv6_targets(host, url, log_q, deadline, private_ok))
        except Exception as exc:
            result.set_exception(exc)
        finally:
            _lookup_slots.release()

    try:
        threading.Thread(target=lookup, daemon=True).start()
    except RuntimeError:
        _lookup_slots.release()
        return None
    return result


class _ClientGone(Exception):
    """A cancelled CONNECT is not evidence about the site or method."""


def _remote_poller(client, hello=False):
    poller = select.poll()
    if client is not None:
        # A zero mask still reports ERR, HUP and NVAL. Never IN: queued data
        # is no goodbye. Before a ClientHello, neither is the end of what the
        # client sends, as it may still want a reply. After one it is: TLS
        # needs more from the client, so an ordinary close shows here too.
        poller.register(client, select.POLLRDHUP if hello else 0)
    return poller


def _wait_remote(poller, client, seconds):
    ready = poller.poll(max(0, seconds) * 1000)
    # Give cancellation priority even when a remote also became ready.
    if client is not None and any(fd == client.fileno() for fd, _ in ready):
        raise _ClientGone
    return ready


def connect_remote(host, port, use_doh, log_q, doh_url=None, fallback=False, timeout=None,
                   private_ok=False, network_dns=None, client=None, hello=False):
    """Stagger TCP attempts within one deadline. Only the winner carries data.
    Gives up when `client` leaves; `hello` says that it sent its ClientHello."""
    # Automatic can retry long after the first connection. Check temporary
    # Wi-Fi sign-in permission for each lookup, including retries.
    if use_doh and network_dns is not None and network_dns():
        use_doh = False
    ips, need_v6 = dns.connection_targets(host, use_doh, log_q, doh_url, fallback,
                                          private_ok)
    deadline = time.monotonic() + (CONNECT_TIMEOUT if timeout is None else timeout)
    if not ips and need_v6:
        # No IPv4 route. IPv6 is required even if all optional workers are busy.
        ips = dns.ipv6_targets(host, doh_url, log_q, deadline, private_ok)
        need_v6 = False
    v4 = [ip for ip in ips if ":" not in ip]
    v6 = [ip for ip in ips if ":" in ip]
    # Preserve IPv4 preference, but give the other family the next attempt.
    pending = v4[:1] + v6[:1] + v4[1:] + v6[1:]
    next_try = None
    lookup = None
    active = {}
    poller = _remote_poller(client, hello)
    error = OSError(f"No reachable address for {host}")
    try:
        while time.monotonic() < deadline:
            now = time.monotonic()
            if need_v6 and next_try is not None and now >= next_try:
                if dns.ipv6_available():
                    if active or pending:
                        lookup = _start_ipv6(host, doh_url, log_q, deadline, private_ok)
                    else:
                        pending.extend(dns.ipv6_targets(host, doh_url, log_q, deadline, private_ok))
                        if time.monotonic() >= deadline:
                            break
                need_v6 = False
            if lookup and (lookup.done() or not (active or pending)):
                try:
                    pending[:0] = lookup.result(timeout=max(0, deadline - now))
                except Exception as exc:
                    log_q.put(("DEBUG", f"IPv6 lookup failed for {host}: {type(exc).__name__}"))
                lookup = None

            if pending and (not active or now >= next_try):
                if client is not None:
                    _wait_remote(poller, client, 0)  # DNS may have blocked.
                # Keep the first attempt alive on high-latency networks and
                # rotate older backups to bound descriptors per client.
                if len(active) >= _MAX_PENDING_CONNECTS:
                    fd = list(active)[1]
                    poller.unregister(fd)
                    active.pop(fd).close()
                ip = pending.pop(0)
                family = socket.AF_INET6 if ":" in ip else socket.AF_INET
                try:
                    sock = socket.socket(family, socket.SOCK_STREAM)
                except OSError as exc:
                    error = exc
                    next_try = now
                    continue
                try:
                    sock.setblocking(False)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    code = sock.connect_ex((ip, port))
                    if code not in (0, errno.EINPROGRESS):
                        raise OSError(code, os.strerror(code))
                    poller.register(sock, select.POLLOUT)
                    active[sock.fileno()] = sock
                    next_try = now + _CONNECT_DELAY
                except OSError as exc:
                    error = exc
                    sock.close()
                    next_try = now
                    continue

            if not active and not lookup:
                raise error
            wake = deadline
            if pending or need_v6:
                wake = min(wake, next_try)
            if lookup:
                wake = min(wake, now + 0.025)
            for fd, _events in _wait_remote(poller, client, wake - time.monotonic()):
                sock = active[fd]
                code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if not code:
                    sock.setblocking(True)
                    _enable_keepalive(sock)
                    return active.pop(fd)
                error = OSError(code, os.strerror(code))
                poller.unregister(fd)
                active.pop(fd).close()
                next_try = time.monotonic()
        raise TimeoutError(f"Connection to {host} timed out")
    finally:
        for sock in active.values():
            sock.close()


def _log_failure(log_q, host, port, error):
    log_q.put(events.failed(host, port, error))


def _refuses(data):
    """Whether the browser broke off the TLS handshake, as it does over a
    certificate it does not trust, from its first bytes after the ClientHello.
    None while there are too few of them to tell.

    In TLS 1.3 this message is encrypted, but its size gives it away: nothing
    else a browser says at this point is that short.
    """
    data = data[before_hello(data):]
    if len(data) < 7:
        return None
    size = int.from_bytes(data[3:5], "big")
    return (data[0] == 0x15 and (size != 2 or data[5] == 2)
            or data[0] == 0x17 and size == _ENCRYPTED_ALERT)


def _readable(sock, timeout):
    """Wait for data without touching the socket's timeout, which the other
    relay thread's sends share. (select() would fail above descriptor 1023.)"""
    poller = select.poll()
    poller.register(sock, select.POLLIN)
    return bool(poller.poll(max(0, timeout) * 1000))


def _shutdown(sock, how=socket.SHUT_RDWR):
    try: sock.shutdown(how)
    except OSError: pass


def relay(client, remote, first=None, limit=None, records=None, cut_off=None,
          answered=None, broke=lambda: None, resend=None):
    """Copy bytes both ways until both sides finish, or either side breaks.

    The remote is read from the start, because some protocols (SSH, SMTP)
    speak server-first. `first`, if given, sends the client's opening bytes.
    `limit`, if given, is how many more client bytes belong to this request;
    anything past it never reaches the server, which may be the wrong one, and
    the connection ends once the reply is through.
    `cut_off()` is called once if the remote, followed by `records`, falls
    silent or breaks off in the middle of a TLS record. A connection the
    client has already left says nothing about the site.
    `answered()` is called once when the remote replies to something the
    client sent here, after the opening bytes.
    `broke()` is called once instead when no secure connection comes about:
    the client refuses the certificate, or the remote hangs up right away.
    `resend(hello)`, if given, sends another ClientHello, should the site ask
    the client for one (HelloRetryRequest). It names the site like the first.
    """
    began = time.monotonic()
    refused = threading.Event()
    client_left = threading.Event()
    client_spoke = threading.Event()
    upload_done = threading.Event()
    download_done = threading.Event()
    last_progress = 0.0
    replied = False

    def abort():
        _shutdown(client)
        _shutdown(remote)

    def pump(src, dst, done, peer_done, start=None, limit=None, records=None):
        nonlocal last_progress, replied
        upload = src is client
        told = records is None
        heard = upload or answered is None
        opening = b"" if upload and answered is not None else None
        again = resend if upload else None

        def broken_off():
            if client_left.is_set():
                return
            if not told and records.partial:
                cut_off()
            if (not heard and not refused.is_set()
                    and time.monotonic() - began < _CUT_SOON):
                broke()

        try:
            if start is not None:
                start()
                last_progress = time.monotonic()
            while True:
                if not told and records.partial and not _readable(src, STALL_WAIT):
                    told = True
                    cut_off()
                    if not heard and not refused.is_set():
                        heard = True
                        broke()
                before = hello = b""
                try:
                    chunk = src.recv(BUFFER)
                    if again is not None:
                        before, hello, chunk = _another_hello(src, chunk)
                except OSError as exc:
                    if upload:
                        client_left.set()
                    elif isinstance(exc, ConnectionResetError):
                        broken_off()
                    raise
                if hello:
                    dst.sendall(before)
                    again(hello)
                    last_progress = time.monotonic()
                    if opening is not None:
                        opening = b""           # the client's verdict is yet to come
                    again = None
                    if not chunk:
                        continue
                elif len(chunk) > before_hello(chunk):
                    again = None                # it would have come now
                if not chunk:
                    # Also reached when the other thread met the reset first
                    # and shut both sides down.
                    if upload:
                        client_left.set()
                    else:
                        broken_off()
                    _shutdown(dst, socket.SHUT_WR)
                    break
                if records is not None:
                    records.feed(chunk)
                if opening is not None:
                    opening += chunk[:64]
                    refusal = _refuses(opening)
                    if refusal is not None:
                        opening = None
                        if refusal:
                            refused.set()
                            broke()
                        else:
                            client_spoke.set()
                elif not heard and client_spoke.is_set() and not upload:
                    heard = True
                    answered()
                if limit is not None:
                    if len(chunk) > limit:
                        if limit:
                            dst.sendall(chunk[:limit])
                        asked = time.monotonic()
                        # A server that closes after its reply, as asked, ends
                        # this. One that does not is hung up on.
                        while not peer_done.wait(0.1):
                            idle = time.monotonic() - max(asked, last_progress)
                            if idle >= (_REUSE_WAIT if replied else HALF_CLOSE_TIMEOUT):
                                break
                        abort()
                        return
                    limit -= len(chunk)
                dst.sendall(chunk)
                last_progress = time.monotonic()
                replied = replied or not upload
        except (OSError, ValueError):
            # A broken side must release the other one too, or its thread and
            # connection slot would stay blocked.
            abort()
            return
        finally:
            done.set()

        # The remaining pump may be blocked inside recv or sendall, unable
        # to check its own idle time. Watch it from the side that saw EOF.
        # Earlier silence during a long transfer never counts against it.
        closed_at = time.monotonic()
        while not peer_done.is_set():
            idle = time.monotonic() - max(closed_at, last_progress)
            if idle >= HALF_CLOSE_TIMEOUT:
                abort()
                return
            peer_done.wait(min(_POLL_SECONDS, HALF_CLOSE_TIMEOUT - idle))

    back = threading.Thread(target=pump, args=(remote, client, download_done, upload_done),
                            kwargs={"records": records}, daemon=True)
    back.start()
    pump(client, remote, upload_done, download_done, first, limit)
    back.join()


def _read_client_hello(client, data):
    """Read until `data` holds the whole first TLS record, so a ClientHello
    split over several reads is still fragmented in full. Other traffic is
    returned as soon as it arrives."""
    if not data:
        data = client.recv(BUFFER)
    deadline = time.monotonic() + CLIENT_HELLO_TIMEOUT
    while data[:1] == b"\x16" and len(data) < _first_record_size(data):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not _readable(client, remaining):
            break
        chunk = client.recv(BUFFER)
        if not chunk:
            break
        data += chunk
    return data


def _another_hello(client, data):
    """(what comes before it, the ClientHello, what comes after it) if the
    client's answer to the site, which starts with `data`, is one."""
    start = before_hello(data)
    if data[start:start + 1] != b"\x16":
        return b"", b"", data
    answer = _read_client_hello(client, data[start:])
    if not is_client_hello(answer):
        return b"", b"", data[:start] + answer
    size = _first_record_size(answer)
    return data[:start], answer[:size], answer[size:]


def _first_record_size(data):
    return 5 + int.from_bytes(data[3:5], "big") if len(data) >= 5 else 6


def _first_to_speak(client, remote, early):
    """'client' or 'remote': which side sends first. TLS clients do; SSH and
    mail servers do."""
    if early:
        return "client"
    poller = select.poll()
    poller.register(client, select.POLLIN)
    poller.register(remote, select.POLLIN)
    ready = {fd for fd, _event in poller.poll()}
    return "client" if client.fileno() in ready else "remote"


def _automatic(client, remote, host, port, frag, log_q, early, connect, track, memory,
               records, snapshot):
    """Send the ClientHello each way in turn until the site answers.

    Returns (remote, start, answered, broke, resend) to relay, or Nones when
    nothing got through. A reply alone does not show that the site sent it: a
    filter can answer in its place. So the method is remembered only by `answered`,
    once the client has accepted the site's certificate and the site replied
    again. If the connection breaks before that, `broke` has the next one
    start with another method: this one cannot be repeated for the client.
    A connection that is reset, or answered with anything but a TLS handshake,
    has failed, and the next method starts at once on a fresh one. One that
    stays silent may only be slow: the next method starts beside it, and the
    first to be answered wins. All of them share one time limit.
    """
    if _first_to_speak(client, remote, early) == "remote":
        return remote, None, None, None, None
    first = _read_client_hello(client, early)
    if not first:
        return remote, lambda: _shutdown(remote, socket.SHUT_WR), None, None, None
    if not is_client_hello(first):
        return remote, lambda: remote.sendall(first), None, None, None
    size = _first_record_size(first)
    hello, rest = first[:size], first[size:]
    known = memory.get(host) is not None
    tries = memory.order(host, frag)
    ambiguous = shaping.ambiguous_methods(hello, tries)
    limit = RETRY_LIMIT if memory.failed_lately(host) else REPLY_LIMIT
    share = limit / len(tries)
    deadline = time.monotonic() + limit
    waiting = {}                # descriptor: (socket, index of its method)
    poller = _remote_poller(client, hello=True)
    refusal = None              # the last (socket, reply) that was no handshake
    unreachable = None          # why a further connection could not be opened
    index = attempts = 0
    next_at = 0.0

    def moving_on(tried, kind):
        if tried + 1 == index < len(tries):
            if tries[tried] in ambiguous or tries[index] in ambiguous:
                log_q.put(events.make("connection_retry", host=host))
                return
            log_q.put(events.make(kind, host=host, method=shaping.name(*tries[tried]),
                                  next=shaping.name(*tries[index])))

    while (now := time.monotonic()) < deadline and (waiting or index < len(tries)):
        if index < len(tries) and now >= next_at:
            if index:
                _wait_remote(poller, client, 0)
                if waiting and next_at:
                    moving_on(index - 1, "retry")
                try:
                    remote = connect(min(share, deadline - now))
                except _ClientGone:
                    raise
                except Exception as e:
                    unreachable = e
                    index = len(tries)      # the site itself cannot be reached now
                    continue                # an earlier method may still get its answer
                track(remote)
            _wait_remote(poller, client, 0)
            tried, index = index, index + 1
            attempts += 1
            next_at = time.monotonic() + share
            try:
                send_hello(remote, hello, *tries[tried])
                if rest:
                    remote.sendall(rest)
            except OSError:
                pass                        # reading it reports the same
            waiting[remote.fileno()] = (remote, tried)
            poller.register(remote, select.POLLIN)
        wake = min(deadline, next_at) if index < len(tries) else deadline
        for fd, _event in _wait_remote(poller, client, wake - time.monotonic()):
            sock, tried = waiting.pop(fd)
            poller.unregister(fd)
            try:
                reply = sock.recv(BUFFER)
            except OSError:
                reply = b""
            if reply[:1] == b"\x16":
                method = tries[tried]
                name = shaping.name(*method)
                distinct = method not in ambiguous
                if distinct and known and not tried:
                    log_q.put(events.make("using", host=host, method=name))

                def resend(hello):
                    nonlocal distinct
                    if distinct and method in shaping.ambiguous_methods(hello, tries):
                        distinct = False
                    send_hello(sock, hello, *method)

                def answered():
                    if not distinct:
                        memory.recovered(host, snapshot)
                    elif memory.worked(host, *method, snapshot):
                        log_q.put(events.make("learned", host=host, method=name))

                def broke():
                    if not distinct:
                        if memory.current(snapshot):
                            log_q.put(events.make("handshake_failed", host=host))
                        return
                    remaining = memory.rejected(host, *method, snapshot)
                    if remaining is None:
                        return
                    if remaining:
                        log_q.put(events.make("not_secure", host=host, method=name))
                    else:
                        log_q.put(events.make("never_secure", host=host))

                records.feed(reply)
                client.sendall(reply)
                return sock, None, answered, broke, resend
            if reply:
                refusal = sock, reply
            moving_on(tried, "retry_failed")
            if tried + 1 == index:
                next_at = 0.0               # nothing to wait for
    _wait_remote(poller, client, 0)
    # Only a site that every method was tried on says something about methods.
    if unreachable is not None:
        _log_failure(log_q, host, port, unreachable)
    elif ambiguous:
        kind = "attempt_timeout" if attempts < len(tries) else "attempts_failed"
        log_q.put(events.make(kind, host=host))
    elif attempts < len(tries):
        log_q.put(events.make("no_time", host=host, tried=attempts, all=len(tries)))
    else:
        log_q.put(events.make("no_method", host=host))
    if refusal:
        # Whatever the site said, such as a TLS alert, is the client's to see.
        sock, reply = refusal
        client.sendall(reply)
        return sock, None, None, None, None
    if attempts == len(tries):
        memory.failed(host, snapshot)
    return None, None, None, None, None


def handle_connect(client, host, port, use_doh, frag, log_q, doh_url=None, fallback=False,
                   shape=PIECES,
                   early=b"", track=None, memory=None, skip=None, network_dns=None):
    remote = None
    # A site on the skip list that still came here: pass it on unsplit.
    plain = skip is not None and skip(host)
    automatic = shape == AUTO and not plain
    if automatic:
        if memory is None:
            from helloshard.learned import shared
            memory = shared()
        snapshot = memory.snapshot()
    if plain:
        log_q.put(events.make("skips", host=host))
    try:
        try:
            remote = connect_remote(host, port, use_doh, log_q, doh_url=doh_url,
                                    fallback=fallback, private_ok=plain, network_dns=network_dns,
                                    client=client if automatic else None)
        except _ClientGone:
            return
        except Exception as e:
            if automatic and _remote_poller(client).poll(0):
                return  # The client left during a failed lookup.
            _log_failure(log_q, host, port, e)
            try: client.sendall(_BAD_GATEWAY)
            except OSError: pass
            return
        if track is not None:
            track(remote)
        try:
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        except OSError:
            return

        records = Records()

        def cut_off():
            log_q.put(events.make("cut_off", host=host, size=records.received // 1024))

        if automatic:
            opened = [remote]

            def connect(timeout):
                sock = connect_remote(host, port, use_doh, log_q, doh_url=doh_url,
                                      fallback=fallback, timeout=timeout,
                                      private_ok=plain, network_dns=network_dns,
                                      client=client, hello=True)
                opened.append(sock)
                return sock

            chosen = None
            try:
                chosen, start, answered, broke, resend = _automatic(
                    client, remote, host, port, frag, log_q, early, connect,
                    track or (lambda sock: None), memory, records, snapshot)
            except _ClientGone:
                return
            finally:
                for sock in opened:
                    if sock is not chosen:
                        try: sock.close()
                        except OSError: pass
            remote = chosen
            if remote is not None:
                relay(client, remote, start, records=records, cut_off=cut_off,
                      answered=answered, broke=broke, resend=resend)
            return

        def send_first():
            first = _read_client_hello(client, early)
            if not first:
                _shutdown(remote, socket.SHUT_WR)
            elif is_client_hello(first) and not plain:
                log_q.put(events.make("split", fragment=frag, host=host, port=port))
                size = _first_record_size(first)
                send_hello(remote, first[:size], shape, frag)
                if first[size:]:
                    remote.sendall(first[size:])
            else:
                remote.sendall(first)

        relay(client, remote, send_first, records=records, cut_off=cut_off,
              resend=None if plain else lambda hello: send_hello(remote, hello, shape, frag))
    finally:
        if remote is not None:
            try: remote.close()
            except OSError: pass


def _strip_hop_by_hop(headers_block):
    header_block, separator, body = headers_block.partition(b"\r\n\r\n")
    if not separator:
        return headers_block

    lines = header_block.split(b"\r\n")
    connection_tokens = set()
    for line in lines:
        name, sep, value = line.partition(b":")
        if sep and name.strip().lower() in (b"connection", b"proxy-connection"):
            connection_tokens.update(
                token.strip().lower() for token in value.split(b",") if token.strip())

    # Transfer-Encoding and Trailer remain because the body is forwarded
    # unchanged. Removing either while passing through chunk framing would
    # make the upstream parse the request body incorrectly.
    removed = _HOP_BY_HOP | connection_tokens
    if b"upgrade" in connection_tokens:
        # A protocol upgrade needs both headers to reach the upstream. relay()
        # already forwards the upgraded byte stream in both directions.
        removed.discard(b"connection")
        removed.discard(b"upgrade")

    out = []
    for line in lines:
        name, sep, _ = line.partition(b":")
        if sep and name.strip().lower() in removed:
            continue
        out.append(line)
    return b"\r\n".join(out) + separator + body


def _split_host_port(authority, default_port):
    """Split a 'host:port' authority into (host, port), or None if malformed.

    A bracketed IPv6 literal ('[2001:db8::1]:443' or '[2001:db8::1]') has its
    brackets stripped so the bare address reaches the resolver, which rejects
    the bracketed form.
    """
    # User information and URL suffixes do not belong in a proxy authority.
    if any(c in authority for c in "@/?#") or not authority.isprintable():
        return None
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return None
        host, tail = authority[1:end], authority[end + 1:]
        if not tail:
            return host, default_port
        if not tail.startswith(":"):
            return None
        port_s = tail[1:]
    elif ":" in authority:
        host, _, port_s = authority.rpartition(":")
    else:
        return authority, default_port
    try:
        return host, int(port_s)
    except ValueError:
        return None


def _http_target(url):
    """(host, port, path) of an absolute-form request URL such as
    'http://host:port/path', or None if the URL is malformed."""
    if not url.lower().startswith("http://"):
        return None
    s = url[7:]
    cuts = [i for i in (s.find("/"), s.find("?"), s.find("#")) if i >= 0]
    cut = min(cuts) if cuts else len(s)
    hp = s[:cut]
    suffix = s[cut:]
    if "#" in suffix:
        suffix = suffix.split("#", 1)[0]
    if suffix.startswith("?"):
        path = "/" + suffix
    elif suffix.startswith("#"):
        path = "/"
    else:
        path = suffix or "/"
    parsed = _split_host_port(hp, 80)
    if parsed is None or not parsed[0] or not 1 <= parsed[1] <= 65535:
        return None
    return parsed[0], parsed[1], path


def _close_after_response(headers):
    """Ask the server to close after one response.

    A client may reuse its proxy connection for a different site. This proxy
    relays one request per connection, so a reused connection would deliver
    the second request to the first site. Upgrades (WebSocket) keep theirs.
    """
    block, _, body = headers.partition(b"\r\n\r\n")
    lines = [line for line in block.split(b"\r\n") if line]
    if not any(line.lower().startswith(b"upgrade:") for line in lines):
        lines.append(b"Connection: close")
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def _body_length(headers):
    """Request body size in bytes, or None when it cannot be known up front
    (chunked bodies, protocol upgrades, malformed lengths). Raises ValueError
    for lengths that contradict each other."""
    length = None
    for line in headers.partition(b"\r\n\r\n")[0].split(b"\r\n"):
        name, _, value = line.partition(b":")
        name = name.strip().lower()
        if name in (b"transfer-encoding", b"upgrade"):
            return None
        if name == b"content-length":
            if not value.strip().isdigit():
                return None
            if length not in (None, int(value)):
                raise ValueError("Conflicting Content-Length")
            length = int(value)
    return length or 0


def handle_http(client, method, url, headers, use_doh, log_q, doh_url=None, fallback=False,
                version="HTTP/1.1", track=None, skip=None, network_dns=None):
    target = _http_target(url)
    if target is None:
        log_q.put(events.make("bad_port"))
        try: client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError: pass
        return
    host, port, path = target
    plain = skip is not None and skip(host)

    headers = _close_after_response(_strip_hop_by_hop(headers))
    try:
        limit = _body_length(headers)
    except ValueError:
        # Servers disagree on which one counts, so none is passed on.
        try: client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError: pass
        return
    if limit is not None:
        block, sep, body = headers.partition(b"\r\n\r\n")
        headers = block + sep + body[:limit]
        limit -= len(body[:limit])

    remote = None
    try:
        try:
            remote = connect_remote(host, port, use_doh, log_q, doh_url=doh_url,
                                    fallback=fallback, private_ok=plain, network_dns=network_dns)
        except Exception as e:
            # Surface an unreachable/unresolvable target as a defined 502,
            # exactly as the CONNECT path does — never a silent client drop.
            # An IPv6-only target on an IPv4-only host fails cleanly here,
            # rather than collapsing the machine's connectivity state.
            _log_failure(log_q, host, port, e)
            try: client.sendall(_BAD_GATEWAY)
            except OSError: pass
            return
        if track is not None:
            track(remote)
        try:
            remote.sendall(f"{method} {path} {version}\r\n".encode(errors="surrogateescape")
                           + headers)
        except OSError as e:
            log_q.put(("DEBUG", f"initial send failed for {host}:{port}: {e}"))
            return
        relay(client, remote, limit=limit)
    finally:
        if remote is not None:
            try: remote.close()
            except OSError: pass


def _is_own_port(host, port, listen_port):
    """True if host:port is HelloShard's own listening socket. Proxying such a
    request would only connect HelloShard to itself, eating a connection slot
    per hop. Other loopback ports are proxied as usual."""
    if listen_port is None or port != listen_port:
        return False
    name = host.strip("[]").rstrip(".").lower()
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def _refuse_loop(client, log_q):
    log_q.put(events.make("loop"))
    try: client.sendall(_LOOP_DETECTED)
    except OSError: pass


def handle_client(client, use_doh, frag, log_q, listen_port=None, doh_url=None, fallback=False,
                  shape=PIECES,
                  track=None, memory=None, skip=None, network_dns=None):
    """Serve one client connection and refuse loops back to our own port.

    `network_dns()` says whether to use the network's own DNS for now. It is
    asked once the request is here, as browsers open connections in advance.
    """
    try:
        # Pass small messages on at once. Otherwise the kernel can hold one back
        # for about 40 ms, until the browser acknowledges the one before it.
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass  # only an optimisation
    try:
        raw = b""
        header_deadline = time.monotonic() + REQUEST_HEADER_TIMEOUT
        while b"\r\n\r\n" not in raw:
            remaining = header_deadline - time.monotonic()
            if remaining <= 0:
                try:
                    client.sendall(
                        b"HTTP/1.1 408 Request Timeout\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return
            client.settimeout(remaining)
            c = client.recv(BUFFER)
            if not c: return
            raw += c
            if len(raw) > 65536:
                try:
                    client.sendall(
                        b"HTTP/1.1 431 Request Header Fields Too Large\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return
        client.settimeout(None)
        hb, _, body = raw.partition(b"\r\n\r\n")
        lines = hb.split(b"\r\n")
        parts = lines[0].decode(errors="surrogateescape").split(" ", 2)
        if (len(parts) < 2 or not parts[0] or not parts[1]
                or not (parts[0].isascii() and parts[0].isprintable())):
            client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        method, url = parts[0], parts[1]
        version = "HTTP/1.0" if parts[2:] == ["HTTP/1.0"] else "HTTP/1.1"
        rh = b"\r\n".join(lines[1:]) + b"\r\n\r\n"
        if url.startswith("/"):
            # Origin-form: a request to HelloShard, never one to proxy. (Passed
            # on, it would try to resolve an empty host.)
            try: client.sendall(_NOT_FOUND)
            except OSError: pass
        elif method.upper() == "CONNECT":
            parsed = _split_host_port(url, 443)
            if parsed is None or not parsed[0] or not 1 <= parsed[1] <= 65535:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            host, port = parsed
            if _is_own_port(host, port, listen_port):
                _refuse_loop(client, log_q)
                return
            log_q.put(events.connect(host, port))
            handle_connect(client, host, port, use_doh, frag, log_q,
                           doh_url=doh_url, fallback=fallback, early=body, track=track,
                           shape=shape, memory=memory, skip=skip, network_dns=network_dns)
        else:
            target = _http_target(url)
            if target is None:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            if _is_own_port(target[0], target[1], listen_port):
                _refuse_loop(client, log_q)
                return
            # Never queue paths or query strings, even for detailed Activity.
            host, port, _path = target
            log_q.put(events.request(method, host, port))
            handle_http(client, method, url, rh + body, use_doh, log_q,
                        doh_url=doh_url, fallback=fallback, version=version, track=track,
                        skip=skip, network_dns=network_dns)
    except Exception as e:
        log_q.put(("DEBUG", f"handle_client: {e}"))
    finally:
        try: client.close()
        except OSError: pass

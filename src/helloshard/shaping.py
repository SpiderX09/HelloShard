"""Ways to send the TLS ClientHello so a filter cannot read the site's name.

The ClientHello names the site in plain text (the SNI). A filter that reads
only the first packet, or a single TLS record, misses a name that is split.
Each method turns one ClientHello record into the pieces to send, each sent as
its own TCP write. The server always receives exactly the same handshake.
"""
from __future__ import annotations

import fcntl
import struct
import termios
import time

from helloshard.i18n import N_, Text, _, ngettext

PIECES, SPLIT_NAME, RECORDS, RECORDS_PIECES, AUTO = range(5)

# (title, description), indexed by method number. The order is stored in
# settings, so new methods go at the end.
METHODS = (
    (N_("Small pieces"), N_("Sends the start of each connection a few bytes at a time")),
    (N_("Name split"), N_("Cuts the start of each connection through the site's name. "
                          "Fastest")),
    (N_("Record split"), N_("Divides the site's name between two TLS records. Gets past "
                            "filters that join pieces back together")),
    (N_("Record split + pieces"), N_("Both at once. Most thorough, slowest")),
    (N_("Automatic"), N_("Tries each method on a site that is blocked, and remembers "
                         "the one that gets through")),
)

# Methods that use the piece size.
USES_PIECE_SIZE = (PIECES, RECORDS_PIECES)
# Methods that show the piece size setting: Automatic may fall back to pieces.
SHOWS_PIECE_SIZE = USES_PIECE_SIZE + (AUTO,)


def title(method):
    return _(METHODS[method][0])


def explanation(method):
    return _(METHODS[method][1])


def describe(method, frag):
    if method in USES_PIECE_SIZE:
        return ngettext("{method}, {size} byte", "{method}, {size} bytes", frag).format(
            method=title(method), size=frag)
    return title(method)


def name(method, frag):
    """For Activity, which is shown in the user's language and copied in English."""
    title = Text(METHODS[method][0])
    if method in USES_PIECE_SIZE:
        return Text(N_("{method} ({size} B)"), method=title, size=frag)
    return title


def key(method, frag):
    """What identifies a setting: the piece size matters only where it is used."""
    return (method, frag if method in USES_PIECE_SIZE else None)


def find_sni(record):
    """(start, end) of the site name inside a ClientHello record, or None.
    Never raises on malformed input."""
    try:
        if record[0] != 0x16 or record[5] != 0x01:
            return None
        off = 5 + 4 + 2 + 32                            # headers, version, random
        off += 1 + record[off]                          # session id
        off += 2 + int.from_bytes(record[off:off + 2], "big")   # cipher suites
        off += 1 + record[off]                          # compression methods
        end = off + 2 + int.from_bytes(record[off:off + 2], "big")
        off += 2
        while off + 4 <= end:
            kind = int.from_bytes(record[off:off + 2], "big")
            size = int.from_bytes(record[off + 2:off + 4], "big")
            if kind == 0:                               # server_name
                # list length (2), name type (1), name length (2), name
                name_len = int.from_bytes(record[off + 7:off + 9], "big")
                start = off + 9
                if record[off + 6] != 0 or start + name_len > len(record) or not name_len:
                    return None
                return start, start + name_len
            off += 4 + size
    except IndexError:
        return None
    return None


def is_client_hello(data):
    return len(data) > 5 and data[0] == 0x16 and data[1] == 0x03 and data[5] == 0x01


def before_hello(data):
    """How many bytes of ChangeCipherSpec, sent for old middleboxes, come
    before a ClientHello that a site asked for again."""
    return 6 if data[:1] == b"\x14" else 0


def _cut(data, points):
    points = sorted({p for p in points if 0 < p < len(data)})
    return [data[a:b] for a, b in zip([0] + points, points + [len(data)])]


def _pieces(data, frag):
    frag = max(1, frag)
    return [data[i:i + frag] for i in range(0, len(data), frag)]


def _records(record, cut):
    """Split one TLS record's payload at `cut` (an offset into the record)."""
    header, payload = record[:3], record[5:]
    cut -= 5
    parts = [payload[:cut], payload[cut:]]
    return [header + len(p).to_bytes(2, "big") + p for p in parts if p]


def _layout(length, sni, method, frag, limit=None):
    """TLS record boundary and TCP write cuts for a hello with a known name.
    A limit lets Automatic compare layouts without building the payloads."""
    start, end = sni
    middle = (start + end) // 2
    if method in (SPLIT_NAME, AUTO):
        return None, tuple(sorted({start + 1, middle} - {length}))
    if method == RECORDS:
        return middle, (middle,)
    size = max(1, frag)
    if method == RECORDS_PIECES:
        # The second record adds a five-byte TLS header.
        return middle, range(size, length + 5, size)[:limit]
    points = range(size, length, size)[:limit]
    if start // size == (end - 1) // size:
        # A large piece would hold the whole name.
        points = sorted({*points, middle})[:limit]
    return None, points


def plan(record, method, frag):
    """The writes for one complete ClientHello record."""
    sni = find_sni(record)
    if sni is None:
        return _pieces(record, frag)
    split, points = _layout(len(record), sni, method, frag)
    if split is not None:
        records = _records(record, split)
        if method == RECORDS:
            return records
        return _pieces(b"".join(records), frag)
    return _cut(record, points)


def ambiguous_methods(record, tries):
    """Settings this ClientHello cannot distinguish, even on a fresh socket."""
    sni = find_sni(record)
    if sni is None or len(record) != 5 + int.from_bytes(record[3:5], "big"):
        # The plain pieces fallback isn't evidence for any named method,
        # even when a saved piece size differs from the current one.
        return set(tries)
    seen = {}
    ambiguous = set()
    for attempt in tries:
        split, points = _layout(len(record), sni, *attempt, limit=_FIRST_FLIGHT)
        # After ten cuts only regular pieces can remain. Their spacing
        # already determines the size and therefore the rest of the writes.
        layout = split, tuple(points)
        if layout in seen:
            ambiguous.update((seen[layout], attempt))
        else:
            seen[layout] = attempt
    return ambiguous


# A new connection may have only this many packets on their way at once (Linux's
# initial window). The kernel joins whatever is written beyond them into full
# packets, so pieces alone never reached a name that comes later on.
_FIRST_FLIGHT = 10
_NAME_PIECES = 8         # at most this many cuts through the name
_ACK_WAIT = 1.0          # longest wait for the first flight to arrive


def _wait_until_received(sock, limit):
    """Wait until the other side has acknowledged everything sent."""
    deadline = time.monotonic() + limit
    try:
        while struct.unpack("i", fcntl.ioctl(sock, termios.TIOCOUTQ, bytes(4)))[0]:
            if time.monotonic() >= deadline:
                return
            time.sleep(0.001)
    except (OSError, TypeError, ValueError):
        return              # the send that follows reports a broken connection


def _name_cuts(sni, frag):
    """Offsets that cut a name into pieces, always after its first letter, so
    no packet can hold all of it even if the kernel joins the later pieces."""
    start, end = sni
    step = max(1, frag, -(-(end - start) // _NAME_PIECES))
    return [*range(start + 1, end, step), (start + end) // 2]


def send_hello(sock, record, method, frag, ack_wait=_ACK_WAIT):
    """Send `record` the chosen way. TCP_NODELAY must be on."""
    pieces = plan(record, method, frag)
    for piece in pieces[:_FIRST_FLIGHT]:
        sock.sendall(piece)
    rest = b"".join(pieces[_FIRST_FLIGHT:])
    if not rest:
        return
    # Two records already keep the name apart. One record needs it cut.
    sni = None if method == RECORDS_PIECES else find_sni(record)
    sent = len(record) - len(rest)
    if sni is None or sni[1] <= sent:
        sock.sendall(rest)
        return
    _wait_until_received(sock, ack_wait)
    for piece in _cut(rest, [point - sent for point in _name_cuts(sni, frag)]):
        sock.sendall(piece)


def send_handshake(sock, data, method, frag, ack_wait=_ACK_WAIT):
    """Send whole TLS records of our own, splitting the ClientHello if they
    hold one. That can happen twice: a site may ask for another ClientHello
    (HelloRetryRequest), which names the site again."""
    start = before_hello(data)
    if not is_client_hello(data[start:]):
        sock.sendall(data)
        return
    end = start + 5 + int.from_bytes(data[start + 3:start + 5], "big")
    if start:
        sock.sendall(data[:start])
    send_hello(sock, data[start:end], method, frag, ack_wait)
    if data[end:]:
        sock.sendall(data[end:])

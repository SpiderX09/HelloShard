"""What went wrong, apart from how it is worded.

Whoever reports a problem says which one it is. Counting them must not depend
on the text, which can change or be translated. The values below appear in
"Copy diagnostics" and stay the same in every language.
"""
from __future__ import annotations

import errno
import socket

SECURE_DNS = "secure DNS unavailable"
DNS_CERTIFICATE = "DNS certificate rejected"
PUBLIC_DNS = "public DNS unavailable"
DNS_FAILED = "DNS lookup failed"
DNS_BROKEN = "site DNS broken"
SITE_MISSING = "site does not exist"
NO_ADDRESS = "site has no address"
PRIVATE = "private address refused"
NO_ROUTE = "no route"
NETWORK_CHANGED = "network changed"
REFUSED = "connection refused"
RESET = "connection reset"
TIMEOUT = "connection timeout"
UNREACHABLE = "site unreachable"
HANDSHAKE = "handshake broken off"
RETRY = "method retry"
NO_METHOD = "no method worked"
CUT_OFF = "connection cut off"
BAD_REQUEST = "invalid request"
LOOP = "proxy loop"
LIMIT = "connection limit reached"
PROXY_REPLACED = "automatic proxy setting paused"
SKIP_LIST = "skip list update failed"
RECOVERY = "recovery check failed"
LOGIN_ENTRY = "login entry failed"
START = "start failed"
STOPPED = "stopped unexpectedly"
RESTORE = "restore failed"
OMITTED = "activity events omitted"
OTHER = "other"

ALL = frozenset(value for name, value in list(globals().items())
                if name.isupper() and isinstance(value, str))


class Event(tuple):
    """A (level, text) pair for Activity that also says which problem it is."""

    def __new__(cls, level, text, problem=OTHER):
        event = super().__new__(cls, (level, text))
        event.problem = problem
        return event


def mark(error, problem):
    """Say which problem an exception stands for."""
    error.problem = problem
    return error


def of(error):
    """The problem behind a failed lookup or connection."""
    known = getattr(error, "problem", None)
    if known is not None:
        return known
    if isinstance(error, socket.gaierror):
        return SITE_MISSING if error.errno == socket.EAI_NONAME else DNS_FAILED
    if isinstance(error, ConnectionRefusedError):
        return REFUSED
    if isinstance(error, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return RESET
    if isinstance(error, TimeoutError):
        return TIMEOUT
    if getattr(error, "errno", None) in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        return NO_ROUTE
    return UNREACHABLE

"""What lookups remember, all of it worthless on another network.

One lock guards everything here, so that clear_caches() ends it in one step.
Other files read these values through the module (`dns_state.network`) and never
import them by name: a copy would not notice that the network has changed.
"""
from __future__ import annotations

import contextlib
import threading
import time
from collections import OrderedDict, deque
from concurrent.futures import Future, InvalidStateError
from contextvars import ContextVar

from helloshard import networks
from helloshard.config import (
    DNS_CACHE_MAX, DNS_TTL_MAX, DOH_RETRY_AFTER, DOH_RETRY_MAX, DOH_TIMEOUT)
from helloshard.doh import close_idle

_dns_cache: "OrderedDict[object, tuple[str | tuple[str, ...], float]]" = OrderedDict()
lock = threading.Lock()
network = 0
_sleep_offset = networks.suspended_seconds()
# Carry the network on which a shared lookup began through all fallback paths.
lookup_network = ContextVar("lookup_network", default=None)

# Kept by routes.py: {address family: (usable, until when that is believed)}.
family_state: dict = {}
# Lookups that are running, by network and question. Kept by dns.py.
inflight: "dict[tuple, Future]" = {}


def outdated():
    return lookup_network.get() not in (None, network)


def cache_get(hostname):
    with lock:
        entry = _dns_cache.get(hostname)
        if entry is None:
            return None
        ip, expires = entry
        if time.monotonic() >= expires:
            _dns_cache.pop(hostname, None)
            return None
        _dns_cache.move_to_end(hostname)
        return ip


def cache_put(hostname, ip, ttl):
    with lock:
        if outdated():
            return
        _dns_cache[hostname] = (ip, time.monotonic() + min(ttl, DNS_TTL_MAX))
        _dns_cache.move_to_end(hostname)
        while len(_dns_cache) > DNS_CACHE_MAX:
            _dns_cache.popitem(last=False)


# Negative cache — remembers authoritative "does not exist" (NXDOMAIN) and
# "no usable address" (NODATA for both families) answers so repeated requests
# for the same dead host fail instantly instead of re-running the chain.
# Bounded like the positive cache; shares its lock.
_dns_neg_cache: "OrderedDict[str, tuple[float, str]]" = OrderedDict()


def neg_cache_get(hostname):
    """Return the cached negative reason ('nxdomain' / 'noaddr') or None."""
    with lock:
        entry = _dns_neg_cache.get(hostname)
        if entry is None:
            return None
        expires, reason = entry
        if time.monotonic() >= expires:
            _dns_neg_cache.pop(hostname, None)
            return None
        _dns_neg_cache.move_to_end(hostname)
        return reason


def neg_cache_put(hostname, reason, ttl):
    with lock:
        if outdated():
            return
        _dns_neg_cache[hostname] = (time.monotonic() + ttl, reason)
        _dns_neg_cache.move_to_end(hostname)
        while len(_dns_neg_cache) > DNS_CACHE_MAX:
            _dns_neg_cache.popitem(last=False)


# Built-in DoH servers that failed lately: until when they are tried last,
# how long the next such spell lasts, and whether a lookup is trying it now.
_doh_retry_at: "dict[str, tuple[float, float, bool]]" = {}
doh_failed_at: "dict[str, float]" = {}     # when each of those last failed


class Abandoned(OSError):
    """The network changed while this lookup was running."""


def finish(pending, result=None, error=None):
    # An abandoned lookup may still end one day; nobody waits for it by then.
    with contextlib.suppress(InvalidStateError):
        if error is not None:
            pending.set_exception(error)
        else:
            pending.set_result(result)


def clear_caches(*, resume_only=False):
    """Start a new network generation on startup, route changes and resume, and
    after a Wi-Fi sign-in."""
    global _doh_failures, network, _sleep_offset
    with lock:
        offset = networks.suspended_seconds()
        if resume_only and offset - _sleep_offset <= 1:
            return
        if offset - _sleep_offset > 1:
            recovery.changed()
        _sleep_offset = offset
        network += 1
        close_idle()
        family_state.clear()
        _dns_cache.clear()
        _dns_neg_cache.clear()
        _doh_retry_at.clear()
        doh_failed_at.clear()
        _doh_failures = 0
        obsolete = list(inflight.values())
        inflight.clear()
    for pending in obsolete:
        finish(pending, error=Abandoned("Network changed during DNS lookup"))


def check_resume():
    # Workers can resume before the main loop. Recheck under the cache lock
    # so simultaneous requests after wake invalidate the old answers once.
    if networks.suspended_seconds() - _sleep_offset > 1:
        clear_caches(resume_only=True)


def doh_mark(server, ok):
    with lock:
        if outdated():
            return
        if ok:
            _doh_retry_at.pop(server, None)
            doh_failed_at.pop(server, None)
            return
        doh_failed_at[server] = time.monotonic()
        _until, spell, trying = _doh_retry_at.get(server, (0.0, DOH_RETRY_AFTER, True))
        if trying:              # lookups that fail together count once
            _doh_retry_at[server] = (time.monotonic() + spell,
                                     min(spell * 2, DOH_RETRY_MAX), False)


def doh_demoted(server):
    """Whether to try this server last. Once its time is up, one lookup finds
    out whether it answers again, while the others keep avoiding it."""
    with lock:
        entry = _doh_retry_at.get(server)
        if entry is None:
            return False
        now = time.monotonic()
        if now < entry[0]:
            return True
        _doh_retry_at[server] = (now + DOH_TIMEOUT, entry[1], True)
        return False


# Secure lookups that failed in a row, for the interface to warn about.
_doh_failures = 0
_doh_counts = [0, 0]        # failed and answered since launch, for diagnostics
_doh_times = deque(maxlen=500)      # seconds the latest answers took
_doh_slowest = 0.0


class _Recovery:
    """How long secure DNS took to answer again after a wake or a network change,
    for diagnostics. The clock starts with the first lookup that has a network,
    so neither a quiet computer nor an unplugged cable counts as slow. Every
    call needs lock."""

    def __init__(self):
        self.waiting = False        # nothing has answered since the last change
        self.since = None           # when a lookup first asked after it
        self.count, self.last, self.slowest = 0, 0.0, 0.0

    def changed(self):
        # The desktop reports one change several times: keep the first clock.
        self.waiting = True

    def asked(self, now):
        if self.waiting and self.since is None:
            self.since = now

    def no_network(self):
        self.since = None

    def answered(self, now):
        if self.since is not None:
            self.last = now - self.since
            self.slowest = max(self.slowest, self.last)
            self.count += 1
        self.waiting, self.since = False, None


recovery = _Recovery()


def secure_dns_failures():
    return _doh_failures


def secure_dns_counts():
    """(answered, failed) secure lookups since launch."""
    with lock:
        return _doh_counts[True], _doh_counts[False]


def secure_dns_times():
    """What diagnostics say about speed, in seconds: "typical", "most" (19 of 20
    are faster) and "slowest" of the answers, None without any, and "recovery"
    after wakes and network changes: (how many, the last, the slowest, how long
    the present one is taking so far or None)."""
    with lock:
        times = sorted(_doh_times)
        found = {"typical": None, "most": None, "slowest": None,
                 "recovery": (recovery.count, recovery.last, recovery.slowest,
                              None if recovery.since is None
                              else time.monotonic() - recovery.since)}
        if times:
            found.update(typical=times[len(times) // 2], slowest=_doh_slowest,
                         most=times[len(times) * 19 // 20])
        return found


def expect_recovery():
    """The network is another one, or back after it was gone. Waking up is
    noticed here, as a lookup can come before anyone else knows of it."""
    with lock:
        recovery.changed()


def forget_recovery():
    """Nothing before the proxy starts counts."""
    with lock:
        recovery.waiting, recovery.since = False, None


def note_doh(ok, began=None):
    global _doh_failures, _doh_slowest
    with lock:
        if outdated():
            return
        _doh_failures = 0 if ok else _doh_failures + 1
        _doh_counts[ok] += 1
        if ok:
            now = time.monotonic()
            recovery.answered(now)
            if began is not None:
                _doh_times.append(now - began)
                _doh_slowest = max(_doh_slowest, now - began)

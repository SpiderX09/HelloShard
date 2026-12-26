"""Resolve names with secure DNS, caching and optional ordinary DNS fallback."""
from __future__ import annotations

import contextlib
import errno
import ipaddress
import os
import socket
import base64
import ssl
import time
import threading
import struct
import secrets
from collections import OrderedDict, deque
from concurrent.futures import Future, InvalidStateError
from contextvars import ContextVar
from urllib.parse import urlsplit

from helloshard import __version__, events, networks, problems
from helloshard.doh import close_idle, get as _fragmented_https_get
from helloshard.i18n import _
from helloshard.config import (
    DOH_SERVERS,
    PLAIN_DNS_SERVERS,
    DOH_TIMEOUT,
    DOH_ATTEMPT_TIMEOUT,
    DOH_RETRY_AFTER,
    DOH_RETRY_MAX,
    DNS_TTL_MAX,
    UDP_DNS_TIMEOUT,
    RESOLVE_BUDGET,
    DNS_CACHE_MAX,
)


def _is_ip(h):
    """True if h is a literal IPv4 or IPv6 address (so no DNS is needed)."""
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, h)
            return True
        except (OSError, ValueError):
            pass
    return False

# Sent with every DoH request. Built from the package version, so a release
# never ships an old version number here.
USER_AGENT = "Mozilla/5.0 HelloShard/" + __version__

_dns_cache: "OrderedDict[object, tuple[str | tuple[str, ...], float]]" = OrderedDict()
_dns_lock = threading.Lock()
_network = 0
_sleep_offset = networks.suspended_seconds()
# Carry the network on which a shared lookup began through all fallback paths.
_lookup_network = ContextVar("lookup_network", default=None)


def _outdated():
    return _lookup_network.get() not in (None, _network)


def _cache_get(hostname):
    with _dns_lock:
        entry = _dns_cache.get(hostname)
        if entry is None:
            return None
        ip, expires = entry
        if time.monotonic() >= expires:
            _dns_cache.pop(hostname, None)
            return None
        _dns_cache.move_to_end(hostname)
        return ip


def _cache_put(hostname, ip, ttl):
    with _dns_lock:
        if _outdated():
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


def _neg_cache_get(hostname):
    """Return the cached negative reason ('nxdomain' / 'noaddr') or None."""
    with _dns_lock:
        entry = _dns_neg_cache.get(hostname)
        if entry is None:
            return None
        expires, reason = entry
        if time.monotonic() >= expires:
            _dns_neg_cache.pop(hostname, None)
            return None
        _dns_neg_cache.move_to_end(hostname)
        return reason


def _neg_cache_put(hostname, reason, ttl):
    with _dns_lock:
        if _outdated():
            return
        _dns_neg_cache[hostname] = (time.monotonic() + ttl, reason)
        _dns_neg_cache.move_to_end(hostname)
        while len(_dns_neg_cache) > DNS_CACHE_MAX:
            _dns_neg_cache.popitem(last=False)


# Built-in DoH servers that failed lately: until when they are tried last,
# how long the next such spell lasts, and whether a lookup is trying it now.
_doh_retry_at: "dict[str, tuple[float, float, bool]]" = {}
_doh_failed_at: "dict[str, float]" = {}     # when each of those last failed


def clear_caches(*, resume_only=False):
    """Start a new network generation on startup, route changes and resume, and
    after a Wi-Fi sign-in."""
    global _doh_failures, _network, _sleep_offset
    with _dns_lock:
        offset = networks.suspended_seconds()
        if resume_only and offset - _sleep_offset <= 1:
            return
        if offset - _sleep_offset > 1:
            _recovery.changed()
        _sleep_offset = offset
        _network += 1
        close_idle()
        _family_state.clear()
        _dns_cache.clear()
        _dns_neg_cache.clear()
        _doh_retry_at.clear()
        _doh_failed_at.clear()
        _doh_failures = 0
        obsolete = list(_inflight.values())
        _inflight.clear()
    for pending in obsolete:
        _finish(pending, error=_Abandoned("Network changed during DNS lookup"))


def _doh_mark(server, ok):
    with _dns_lock:
        if _outdated():
            return
        if ok:
            _doh_retry_at.pop(server, None)
            _doh_failed_at.pop(server, None)
            return
        _doh_failed_at[server] = time.monotonic()
        _until, spell, trying = _doh_retry_at.get(server, (0.0, DOH_RETRY_AFTER, True))
        if trying:              # lookups that fail together count once
            _doh_retry_at[server] = (time.monotonic() + spell,
                                     min(spell * 2, DOH_RETRY_MAX), False)


def _doh_demoted(server):
    """Whether to try this server last. Once its time is up, one lookup finds
    out whether it answers again, while the others keep avoiding it."""
    with _dns_lock:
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
    call needs _dns_lock."""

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


_recovery = _Recovery()


def secure_dns_failures():
    return _doh_failures


def secure_dns_counts():
    """(answered, failed) secure lookups since launch."""
    with _dns_lock:
        return _doh_counts[True], _doh_counts[False]


def secure_dns_times():
    """What diagnostics say about speed, in seconds: "typical", "most" (19 of 20
    are faster) and "slowest" of the answers, None without any, and "recovery"
    after wakes and network changes: (how many, the last, the slowest, how long
    the present one is taking so far or None)."""
    with _dns_lock:
        times = sorted(_doh_times)
        found = {"typical": None, "most": None, "slowest": None,
                 "recovery": (_recovery.count, _recovery.last, _recovery.slowest,
                              None if _recovery.since is None
                              else time.monotonic() - _recovery.since)}
        if times:
            found.update(typical=times[len(times) // 2], slowest=_doh_slowest,
                         most=times[len(times) * 19 // 20])
        return found


def expect_recovery():
    """The network is another one, or back after it was gone. Waking up is
    noticed here, as a lookup can come before anyone else knows of it."""
    with _dns_lock:
        _recovery.changed()


def forget_recovery():
    """Nothing before the proxy starts counts."""
    with _dns_lock:
        _recovery.waiting, _recovery.since = False, None


def _note_doh(ok, began=None):
    global _doh_failures, _doh_slowest
    with _dns_lock:
        if _outdated():
            return
        _doh_failures = 0 if ok else _doh_failures + 1
        _doh_counts[ok] += 1
        if ok:
            now = time.monotonic()
            _recovery.answered(now)
            if began is not None:
                _doh_times.append(now - began)
                _doh_slowest = max(_doh_slowest, now - began)


def _secure_dns_error(hostname):
    return problems.mark(socket.gaierror(
        getattr(socket, "EAI_AGAIN", -3),
        f"secure DNS unavailable for {hostname}; no other DNS was used"), problems.SECURE_DNS)


def _no_network_error(hostname):
    return problems.mark(socket.gaierror(
        getattr(socket, "EAI_AGAIN", -3),
        f"no network connection to look up {hostname}"), problems.NO_NETWORK)


def _lookup_error(hostname):
    return (_no_network_error if offline() else _secure_dns_error)(hostname)


# ── Local names ───────────────────────────────────────────────────────────────
# Names that only this machine or network knows. Public DNS answers NXDOMAIN
# for them, which would make routers, NAS boxes and dev hosts unreachable.
_LOCAL_SUFFIXES = (".localhost", ".local", ".lan", ".home", ".internal",
                   ".intranet", ".localdomain", ".home.arpa")
_HOSTS_FILE = "/etc/hosts"
_hosts_cache: tuple = (None, {})


def _hosts_names():
    """{name: ip} from /etc/hosts (IPv4 preferred), re-read when it changes."""
    global _hosts_cache
    try:
        stat = os.stat(_HOSTS_FILE)
        stamp = (stat.st_mtime_ns, stat.st_size)
        if _hosts_cache[0] == stamp:
            return _hosts_cache[1]
        names = {}
        with open(_HOSTS_FILE, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                fields = line.split("#", 1)[0].split()
                if not fields or not _is_ip(fields[0]):
                    continue
                for name in fields[1:]:
                    name = name.lower()
                    if name not in names or (":" in names[name]
                                             and ":" not in fields[0]):
                        names[name] = fields[0]
    except OSError:
        return {}
    _hosts_cache = (stamp, names)
    return names


def _check_name(hostname):
    """Refuse what cannot be a DNS name. Asking for it would fail at every
    server, which must not count as secure DNS being blocked."""
    name = hostname.removesuffix(".")
    if (not name.isascii() or len(name) > 253
            or any(not 1 <= len(label) <= 63 for label in name.split("."))):
        raise problems.mark(socket.gaierror(
            getattr(socket, "EAI_NONAME", -2),
            f"{hostname} is not a valid site name"), problems.BAD_NAME)


def _is_local_name(hostname):
    name = hostname.rstrip(".").lower()
    return "." not in name or name.endswith(_LOCAL_SUFFIXES)


def _system_lookup(hostname):
    info = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    for family in (socket.AF_INET, socket.AF_INET6):
        for fam, _t, _p, _c, sa in info:
            if fam == family:
                return sa[0]
    raise problems.mark(socket.gaierror(f"no usable address for {hostname}"),
                        problems.NO_ADDRESS)


def _negative_error(hostname, reason):
    """gaierror for a cached negative ('nxdomain' / 'noaddr' / 'servfail')."""
    if reason == "servfail":
        msg = f"the DNS records of {hostname} cannot be read (SERVFAIL)"
        problem = problems.DNS_BROKEN
    elif reason == "nxdomain":
        msg = f"{hostname} does not exist (NXDOMAIN)"
        problem = problems.SITE_MISSING
    else:
        msg = f"{hostname} has no usable address (no A or AAAA record)"
        problem = problems.NO_ADDRESS
    return problems.mark(socket.gaierror(getattr(socket, "EAI_NONAME", -2), msg), problem)


class BlockedByDNS(socket.gaierror):
    """The DNS service answered 0.0.0.0 or ::, its way of blocking a name."""
    problem = problems.BLOCKED


def _refuse_blocked(hostname, ip):
    # Connecting there would reach this computer: Linux takes the unspecified
    # address for itself, so a blocked site would open whatever runs here.
    if ip in ("0.0.0.0", "::"):
        raise BlockedByDNS(getattr(socket, "EAI_NONAME", -2),
                           f"{hostname} is blocked by the DNS service")


class PrivateAddress(socket.gaierror):
    """A public name led to this computer or a device on its network."""
    problem = problems.PRIVATE


# This computer. Linux takes the unspecified addresses for itself as well.
_LOOPBACK = tuple(map(ipaddress.ip_network, (
    "127.0.0.0/8", "::1/128", "0.0.0.0/8", "::/128")))
_PRIVATE = _LOOPBACK + tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10",    # Tailscale, and providers that share one address
    "fc00::/7", "fe80::/10")))


# IPv6-only networks reach IPv4 addresses through these (NAT64).
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _is_this_computer(ip):
    """True if connecting to `ip` would reach this computer: only then does it
    pick that same address to call from. Connecting UDP sends nothing."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET,
                           socket.SOCK_DGRAM) as probe:
            probe.connect((ip, 9))
            return probe.getsockname()[0] == ip
    except OSError:
        return False


def _public_only(hostname, ips, secure=True):
    """`ips` without those a public name has no business pointing at.

    Anyone can point a name of theirs at a device behind your router, and a
    web page under that name could then talk to it (DNS rebinding). Browsers
    guard against this by address, which they cannot see behind a proxy.
    The network's own DNS (not `secure`) may rightly name devices on the
    network, such as a sign-in page, but never this computer.
    """
    refused = _PRIVATE if secure else _LOOPBACK
    if secure and any(":" in ip for ip in ips):
        refused += networks.ipv6_neighbours()

    def is_public(ip):
        address = ipaddress.ip_address(ip.partition("%")[0])
        address = getattr(address, "ipv4_mapped", None) or address
        if address in _NAT64:
            address = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        return not (any(address in network for network in refused)
                    or _is_this_computer(str(address)))

    public = tuple(ip for ip in ips if is_public(ip))
    if ips and not public:
        raise PrivateAddress(getattr(socket, "EAI_NONAME", -2),
                             f"{hostname} points to a private address")
    return public


def _no_route_error(hostname, ip):
    """gaierror for a name that resolved only to an address family with no
    usable route on this host (e.g. an AAAA-only host on an IPv4-only network).

    This is a *transport* reachability failure and is kept deliberately
    distinct from the authoritative DNS negatives above: the resolver's answer
    was legitimate — the address simply cannot be reached from here. Raising it
    lets the caller fail fast with a defined "no reachable address" instead of
    committing a socket that is guaranteed to raise WSAENETUNREACH mid-connect.
    It never feeds back into a resolution-trust decision and never triggers an
    unverified re-query."""
    family = "IPv6" if ":" in ip else "IPv4"
    return problems.mark(socket.gaierror(
        getattr(socket, "EAI_NONAME", -2),
        f"{hostname} resolved only to {family} {ip}, which has no usable "
        f"route on this host"), problems.NO_ROUTE)


# ── Address-family routing probe ──────────────────────────────────────────────
# Reachability of each address family, probed via a connected UDP socket.
# connect() on a datagram socket sends no packets — it only asks the kernel to
# pick a route and a source address — so the probe is free and silent. On an
# IPv4-only host this lets the resolver skip the IPv6 DoH/DNS endpoints
# instead of collecting a WSAENETUNREACH from each of them on every pass.
# Cached and re-probed on a coarse timer so a host that gains or loses a
# family is noticed without paying the syscall on every lookup.
_FAMILY_PROBE_ADDR = {
    socket.AF_INET:  "1.1.1.1",
    socket.AF_INET6: "2606:4700:4700::1111",
}
_FAMILY_RECHECK = 30.0  # seconds between route re-probes
_family_state: dict = {}


def _has_route(family):
    try:
        with contextlib.closing(socket.socket(family, socket.SOCK_DGRAM)) as probe:
            probe.connect((_FAMILY_PROBE_ADDR[family], 53))
            src = probe.getsockname()[0]
    except OSError:
        return False
    # A link-local or loopback source address means an interface exists but
    # there is no usable global route.
    return not (src.startswith("fe80") or src in ("::", "::1", "0.0.0.0", "127.0.0.1"))


def offline():
    """Whether this computer has no way out at all right now, as just before
    and after sleep. Asks the kernel each time: a remembered answer could be
    from before the network went away."""
    return not (_has_route(socket.AF_INET) or _has_route(socket.AF_INET6))


def _family_usable(family):
    """True if the host currently has a usable route for this address family."""
    now = time.monotonic()
    with _dns_lock:
        network = _network
        cached = _family_state.get(family)
        if cached is not None and now < cached[1]:
            return cached[0]
    usable = _has_route(family)
    with _dns_lock:
        if network != _network:
            return usable
        _family_state[family] = (usable, now + _FAMILY_RECHECK)
    return usable


def is_stranded(address):
    """True if this computer lost `address`, one of its own, and has another
    way out by now. During a short outage the same address may still return."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    if _is_local_address(family, address):
        return False
    return _family_usable(socket.AF_INET) or _family_usable(socket.AF_INET6)


def _is_local_address(family, address):
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind((address, 0))
    except OSError as exc:
        return exc.errno != errno.EADDRNOTAVAIL
    return True


def _skip_unroutable(server_ip):
    """True if this resolver's address family has no route while the other one
    does — skipping it avoids a guaranteed network-unreachable error. When
    NEITHER family probes usable the filter disengages (fail open), so the
    resolver still tries everything rather than nothing."""
    if ":" in server_ip:
        fam, other = socket.AF_INET6, socket.AF_INET
    else:
        fam, other = socket.AF_INET, socket.AF_INET6
    return not _family_usable(fam) and _family_usable(other)


def _routable_or_raise(hostname, ip, log_q):
    """Gate a *resolved target* address on address-family routability.

    Returns `ip` unchanged when its family has a usable route on this host — or
    when the route state is inconclusive (neither family probes usable → fail
    open, exactly as `_skip_unroutable`). Raises a clean `_no_route_error` when
    the address is in a family with no route while the OTHER family works, e.g.
    an AAAA-only host on an IPv4-only network. This makes target-address
    selection route-aware so an unreachable family is never committed to a
    socket: the caller gets a prompt "no reachable address" instead of a
    mid-connect WSAENETUNREACH (WinError 10051) that would otherwise escape.

    This is a transport-reachability check only. It consults the same route
    probe used to skip unroutable resolver endpoints — never the DNS-trust
    state — so it neither reclassifies an authoritative negative nor triggers
    any fallback to an unverified resolution path."""
    if _skip_unroutable(ip):
        log_q.put(("DEBUG",
                   f"{hostname} -> {ip}: address family has no route on this "
                   f"host — no reachable address"))
        raise _no_route_error(hostname, ip)
    return ip


# ── Plain UDP DNS (RFC 1035) — fallback when DoH endpoints are blocked ──────
_DNS_TYPE_A    = 1
_DNS_TYPE_AAAA = 28
_DNS_TYPE_SOA  = 6

# DNS lookup outcome classes. The parser distinguishes an authoritative
# negative ("this name does not exist") from a transport-level failure
# ("we never got a trustworthy answer") so the resolver chain can stop
# immediately on the former instead of marching through every fallback.
_DNS_OK             = 0   # positive answer — payload is (ip, ttl)
_DNS_NXDOMAIN       = 1   # RCODE 3: the name does not exist (all record types)
_DNS_NODATA         = 2   # RCODE 0, no answer of the queried type
_DNS_TRANSPORT_FAIL = 3   # malformed / timeout / no usable reply
_DNS_SERVFAIL       = 4   # the resolver answered that it could not look it up

# Negative answers are cached with the SOA minimum TTL when the authority
# section provides one (RFC 2308), clamped to these bounds; without a SOA a
# short default keeps dead hosts from being re-queried in a tight loop.
_NEG_TTL_DEFAULT = 30
_NEG_TTL_MIN     = 15
_NEG_TTL_MAX     = 600
_SERVFAIL_TTL    = 5     # it may pass, so only spare the browser's quick retries

_MIN_ATTEMPT_SECS = 0.2   # skip a server when less budget than this remains


def _build_dns_query(hostname, tid, qtype=_DNS_TYPE_A):
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for part in hostname.encode("ascii").split(b"."):
        if not part:
            continue
        if len(part) > 63:
            raise ValueError("DNS label too long")
        qname += bytes([len(part)]) + part
    qname += b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)


def _skip_name(buf, off):
    while off < len(buf):
        l = buf[off]
        if l == 0:
            return off + 1
        if l & 0xC0 == 0xC0:
            return off + 2
        off += 1 + l
    return off


def _negative_ttl(buf, off, nscount):
    """Negative-cache TTL from the authority section's SOA record (RFC 2308).

    `off` points at the first authority record. Returns min(SOA record TTL,
    SOA MINIMUM field) clamped to [_NEG_TTL_MIN, _NEG_TTL_MAX], or
    _NEG_TTL_DEFAULT when there is no parseable SOA.
    """
    for _i in range(nscount):
        if off >= len(buf):
            break
        off = _skip_name(buf, off)
        if off + 10 > len(buf):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        if off + rdlen > len(buf):
            break
        # SOA rdata = MNAME + RNAME (variable-length names) + 5×uint32;
        # MINIMUM is the last of the five, i.e. the final 4 bytes of the
        # rdata. 22 = two 1-byte root names + the 20 fixed bytes.
        if rtype == _DNS_TYPE_SOA and rdlen >= 22:
            minimum = struct.unpack(">I", buf[off + rdlen - 4:off + rdlen])[0]
            return max(_NEG_TTL_MIN, min(int(min(ttl, minimum)), _NEG_TTL_MAX))
        off += rdlen
    return _NEG_TTL_DEFAULT


def _parse_dns_response(buf, expected_tid, want_type=_DNS_TYPE_A, question=None, collect=False):
    """Classify a DNS response. Returns an (outcome, data) tuple:

      (_DNS_OK, (ip, ttl))          — first record of want_type found
      (_DNS_NXDOMAIN, neg_ttl)      — RCODE 3: the name does not exist
      (_DNS_NODATA, neg_ttl)        — name exists, no record of want_type
      (_DNS_SERVFAIL, None)         — RCODE 2: the resolver could not find out
                                      (only when `question` is given)
      (_DNS_TRANSPORT_FAIL, None)   — malformed / mismatched / refused

    NXDOMAIN and NODATA are *authoritative* negatives — whether they may be
    trusted is the caller's decision (DoH yes, plain UDP/TCP no). Never
    raises on malformed or truncated input.
    """
    fail = (_DNS_TRANSPORT_FAIL, None)
    if len(buf) < 12:
        return fail
    tid, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", buf[:12])
    if (tid != expected_tid or not flags & 0x8000
            or flags & 0x7800 or qd != 1):
        return fail
    rcode = flags & 0x000F
    if rcode == 3:
        nxdomain = True
    elif rcode == 0:
        nxdomain = False
    elif (rcode == 2 and question is not None
          and buf[12:12 + len(question)].lower() == question.lower()):
        return _DNS_SERVFAIL, None
    else:
        return fail                  # REFUSED, ... — not an answer
    off = 12
    off = _skip_name(buf, off)
    if off + 4 > len(buf):
        return fail
    # DoH uses transaction ID zero. Check the echoed question as well so a
    # response for another name on a reused connection is never accepted.
    if question is not None and buf[12:off + 4].lower() != question.lower():
        return fail
    question_type, question_class = struct.unpack(">HH", buf[off:off + 4])
    if question_type != want_type or question_class != 1:
        return fail
    off += 4
    # Walk answers, skipping CNAMEs and unrelated types. Secure DNS can
    # collect alternatives for TCP recovery. Other callers take one match.
    # (Walked even for NXDOMAIN, which may carry CNAME answers, so that
    # `off` lands on the authority section for the SOA scan below.)
    addresses = []
    for _i in range(an):
        if off >= len(buf):
            return fail
        owner_start = off
        off = _skip_name(buf, off)
        owner = buf[owner_start:off]
        if off + 10 > len(buf):
            return fail
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        if off + rdlen > len(buf):
            return fail
        if not nxdomain and rtype == want_type and _rclass == 1:
            family = socket.AF_INET if want_type == _DNS_TYPE_A else socket.AF_INET6
            if rdlen == (4 if family == socket.AF_INET else 16):
                ip = socket.inet_ntop(family, buf[off:off + rdlen])
                if not collect:
                    return _DNS_OK, (ip, int(ttl))
                # Only combine records with the same wire owner. Distinct
                # compression encodings conservatively yield fewer candidates.
                if not addresses:
                    first_owner, lifetime = owner, ttl
                if owner == first_owner and len(addresses) < 16 and ip not in addresses:
                    addresses.append(ip)
                    lifetime = min(lifetime, ttl)
        off += rdlen
    if addresses:
        return _DNS_OK, (tuple(addresses), lifetime)
    if nxdomain:
        return _DNS_NXDOMAIN, _negative_ttl(buf, off, ns)
    if flags & 0x0200:               # TC: answers truncated — not trustworthy
        return fail
    return _DNS_NODATA, _negative_ttl(buf, off, ns)


def _udp_dns_query(hostname, server_ip, qtype=_DNS_TYPE_A, timeout=UDP_DNS_TIMEOUT):
    """Send one A/AAAA query over UDP/53; returns a _parse_dns_response tuple."""
    tid = secrets.randbits(16)
    pkt = _build_dns_query(hostname, tid, qtype)
    family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        # A connected UDP socket accepts datagrams only from this resolver.
        # recvfrom() without checking its sender lets a local process inject a
        # forged DNS answer into the lookup.
        s.connect((server_ip, 53))
        s.send(pkt)
        resp = s.recv(2048)
    except OSError:
        return _DNS_TRANSPORT_FAIL, None
    finally:
        try: s.close()
        except OSError: pass
    return _parse_dns_response(resp, tid, qtype)


def _resolve_via_public_udp(hostname, log_q, qtype=_DNS_TYPE_A, deadline=None):
    """Try plain UDP DNS against public resolvers. Returns (ip, ttl) or None.

    Trust boundary: answers on UDP/53 are unauthenticated, so a negative
    (NXDOMAIN/NODATA) here may be a spoofed injection from a hostile network
    and must NOT end the resolution chain — it is treated like any other
    failure and the next server is tried.
    """
    for srv in PLAIN_DNS_SERVERS:
        if _skip_unroutable(srv):
            continue
        timeout = UDP_DNS_TIMEOUT
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout < _MIN_ATTEMPT_SECS:
                break
        outcome, data = _udp_dns_query(hostname, srv, qtype=qtype, timeout=timeout)
        if outcome == _DNS_OK:
            ip, ttl = data
            log_q.put(("DEBUG", f"UDP-DNS  {hostname} -> {ip}  [{srv}]"))
            return ip, max(int(ttl), 30)
        elif outcome in (_DNS_NXDOMAIN, _DNS_NODATA):
            log_q.put(("DEBUG", f"UDP-DNS  {srv}: unauthenticated negative for {hostname} — ignored"))
        else:
            log_q.put(("DEBUG", f"UDP-DNS  {srv} failed for {hostname}"))
    return None


# ── Plain TCP DNS (RFC 7766) — fallback when UDP/53 is intercepted ───────────
# Some ISPs rewrite responses on UDP/53 to public resolvers but pass TCP/53
# through untouched. Wire format: 2-byte big-endian length prefix + DNS msg.


def _tcp_dns_query(hostname, server_ip, qtype=_DNS_TYPE_A, timeout=UDP_DNS_TIMEOUT):
    """Send one A/AAAA query over TCP/53; returns a _parse_dns_response tuple."""
    tid = secrets.randbits(16)
    pkt = _build_dns_query(hostname, tid, qtype)
    framed = struct.pack(">H", len(pkt)) + pkt

    family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect((server_ip, 53))
        s.sendall(framed)
        head = b""
        while len(head) < 2:
            chunk = s.recv(2 - len(head))
            if not chunk:
                return _DNS_TRANSPORT_FAIL, None
            head += chunk
        resp_len = struct.unpack(">H", head)[0]
        body = b""
        while len(body) < resp_len:
            chunk = s.recv(resp_len - len(body))
            if not chunk:
                return _DNS_TRANSPORT_FAIL, None
            body += chunk
    except OSError:
        return _DNS_TRANSPORT_FAIL, None
    finally:
        try: s.close()
        except OSError: pass
    return _parse_dns_response(body, tid, qtype)


def _resolve_via_public_tcp(hostname, log_q, qtype=_DNS_TYPE_A, deadline=None):
    """Try plain TCP DNS against public resolvers. Returns (ip, ttl) or None.

    Trust boundary: same as the UDP pass — an unauthenticated negative must
    NOT end the chain, so it is treated as a failure and the next server is
    tried.
    """
    for srv in PLAIN_DNS_SERVERS:
        if _skip_unroutable(srv):
            continue
        timeout = UDP_DNS_TIMEOUT
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout < _MIN_ATTEMPT_SECS:
                break
        outcome, data = _tcp_dns_query(hostname, srv, qtype=qtype, timeout=timeout)
        if outcome == _DNS_OK:
            ip, ttl = data
            log_q.put(("DEBUG", f"TCP-DNS  {hostname} -> {ip}  [{srv}]"))
            return ip, max(int(ttl), 30)
        elif outcome in (_DNS_NXDOMAIN, _DNS_NODATA):
            log_q.put(("DEBUG", f"TCP-DNS  {srv}: unauthenticated negative for {hostname} — ignored"))
        else:
            log_q.put(("DEBUG", f"TCP-DNS  {srv} failed for {hostname}"))
    return None


def validate_custom_doh_url(url):
    """Return a normalized optional HTTPS DoH endpoint or raise ValueError."""
    if not url or not url.strip():
        return None
    value = url.strip()
    if any(c.isspace() or not c.isprintable() for c in value):
        raise ValueError(_("The address cannot contain spaces"))
    parsed = urlsplit(value)
    if (parsed.scheme.lower() != "https" or not parsed.hostname
            or parsed.username is not None or parsed.fragment):
        raise ValueError(_("Use an https:// address, for example "
                           "https://dns.nextdns.io/PROFILE_ID"))
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError(_("The address has an invalid port")) from exc
    try:
        (parsed.hostname + parsed.path + parsed.query).encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(_("The address can only use plain ASCII characters")) from exc
    return value


def resolver_authority(url):
    """Show only a validated resolver authority, including any explicit port."""
    try:
        endpoint = validate_custom_doh_url(url)
    except ValueError:
        return None
    return urlsplit(endpoint).netloc if endpoint else None


def _doh_lookup(hostname, qtype_name, qtype_num, log_q, deadline=None,
                custom_doh_url=None, optional=False):
    """One DoH pass over the configured servers. Returns (outcome, data).

    Stops at the FIRST authoritative answer — positive, NXDOMAIN or NODATA —
    because DoH runs over verified TLS to a known resolver IP, so a clean
    answer can be trusted (a MITM fails certificate verification, which is
    counted separately below). Servers that transport-fail are skipped; only
    when no server produced a trustworthy reply does the whole pass report
    _DNS_TRANSPORT_FAIL, and only then may the caller fall back to
    unauthenticated UDP/TCP.

    Uses RFC 8484 wire format (Content-Type: application/dns-message) — the
    standard binary DoH protocol every compliant resolver implements
    identically. JSON DoH (`application/dns-json`) is not universally
    supported: Google rejects it at `/dns-query`, Quad9 only accepts RFC 8484
    over HTTP/2, others return 400/505 inconsistently. Binary wire format
    avoids the mismatch entirely and reuses the same parser the UDP path uses.
    The TLS ClientHello is fragmented so DPI engines that fingerprint or
    RST-inject DoH connections cannot block the lookup.
    """
    last_err = None
    cert_failures = 0
    servfails = 0
    began = time.monotonic()
    with _dns_lock:
        if not _outdated():
            _recovery.asked(began)
    if custom_doh_url:
        custom_doh_url = validate_custom_doh_url(custom_doh_url)
        parsed = urlsplit(custom_doh_url)
        server_host = parsed.hostname
        port = parsed.port or 443
        path = parsed.path if parsed.path not in ("", "/") else "/dns-query"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        shown_host = f"[{server_host}]" if ":" in server_host else server_host
        host_header = shown_host
        servers = [(custom_doh_url.strip(), server_host, port, server_host,
                    host_header, path)]
    else:
        servers = []
        for srv in DOH_SERVERS:
            parsed = urlsplit(srv)
            server_host = parsed.hostname
            if not server_host:
                continue
            port = parsed.port or 443
            shown_host = f"[{server_host}]" if ":" in server_host else server_host
            host_header = shown_host
            servers.append((srv, server_host, port, server_host, host_header,
                            parsed.path or "/dns-query"))
        # Stable sort: servers that failed recently go last, so one blocked
        # resolver does not slow down every lookup. Among those, the one left
        # alone the longest goes first: a lookup has time for only a few, and
        # after an outage, when all have failed, each must get its turn.
        servers.sort(key=lambda entry: (_doh_failed_at.get(entry[0], 0.0)
                                        if _doh_demoted(entry[0]) else -1.0))

    for srv, server_host, port, tls_hostname, host_header, path in servers:
        if _outdated():
            raise _Abandoned("Network changed during DNS lookup")
        # Endpoint paths and queries identify profiles. Keep them in the
        # transport and cache keys, outside Activity and its clipboard export.
        display = "custom resolver" if custom_doh_url else srv
        try:
            if _is_ip(server_host) and _skip_unroutable(server_host):
                continue
            timeout = DOH_TIMEOUT if custom_doh_url else DOH_ATTEMPT_TIMEOUT
            if deadline is not None:
                timeout = min(timeout, deadline - time.monotonic())
                if timeout < _MIN_ATTEMPT_SECS:
                    break

            # RFC 8484 §4.1: id SHOULD be 0 for HTTP cache friendliness.
            tid = 0
            pkt = _build_dns_query(hostname, tid, qtype_num)
            b64 = base64.urlsafe_b64encode(pkt).rstrip(b"=").decode("ascii")
            query_sep = "&" if "?" in path else "?"
            status, body = _fragmented_https_get(
                server_host, f"{path}{query_sep}dns={b64}",
                headers={
                    "Accept":     "application/dns-message",
                    "User-Agent": USER_AGENT,
                },
                timeout=timeout,
                tls_hostname=tls_hostname,
                host_header=host_header,
                port=port, endpoint=srv,
            )
            if status != 200 or len(body) < 12:
                log_q.put(("DEBUG",
                           f"DoH  {display} returned HTTP {status} for {hostname}"))
                _doh_mark(srv, False)
                continue
            outcome, data = _parse_dns_response(body, tid, qtype_num, pkt[12:], True)
            _doh_mark(srv, outcome != _DNS_TRANSPORT_FAIL)
            if outcome == _DNS_SERVFAIL:
                # The resolver works; the site's own DNS does not, often because
                # its DNSSEC signatures are broken. A second one may know better.
                servfails += 1
                log_q.put(("DEBUG", f"DoH  {hostname} {qtype_name}: SERVFAIL  [{display}]"))
                if servfails == 2:
                    break
                continue
            if outcome == _DNS_OK:
                ip, ttl = data
                log_q.put(("DEBUG",
                           f"DoH  {hostname} {qtype_name} -> {ip}  [{display}]"))
                _note_doh(True, began)
                return _DNS_OK, (ip, max(int(ttl), 30))
            if outcome == _DNS_NXDOMAIN or outcome == _DNS_NODATA:
                # Authoritative negative over authenticated TLS — trustworthy,
                # so it ends the pass just like a positive answer would.
                label = "NXDOMAIN" if outcome == _DNS_NXDOMAIN else "NODATA"
                log_q.put(("DEBUG",
                           f"DoH  {hostname} {qtype_name}: {label} "
                           f"(authoritative)  [{display}]"))
                _note_doh(True, began)
                return outcome, data
            continue  # transport-level failure from this server — try next
        except ssl.SSLCertVerificationError as e:
            # A cert that fails verification is a distinct signal from a DPI
            # reset/timeout: the resolver either rotated to a cert without an
            # IP SAN, or the TLS connection is being intercepted by a MITM CA
            # trusted on this machine. Counted so the pass can flag it loudly.
            cert_failures += 1
            _doh_mark(srv, False)
            log_q.put(("DEBUG",
                       f"DoH  {display}: certificate verification failed"))
            last_err = e
        except Exception as e:
            log_q.put(("DEBUG",
                       f"DoH  {display} failed for {hostname} ({qtype_name}): "
                       f"{type(e).__name__}"))
            _doh_mark(srv, False)
            last_err = e
    if servfails:
        _note_doh(True, began)
        if custom_doh_url or servfails == 2:
            return _DNS_SERVFAIL, _SERVFAIL_TTL
        return _DNS_TRANSPORT_FAIL, None
    if last_err is not None:
        if cert_failures:
            log_q.put(events.make("dns_certificate", count=cert_failures, host=hostname))
        else:
            log_q.put(("DEBUG",
                       f"All DoH servers exhausted for {hostname} "
                       f"({qtype_name}): {type(last_err).__name__}"))
    # Without a network, apps retry many times a second. That says nothing
    # about secure DNS.
    if offline():
        with _dns_lock:
            _recovery.no_network()
    elif not optional:
        _note_doh(False)
    return _DNS_TRANSPORT_FAIL, None


class _NoLog:
    def put(self, _event):
        pass


def secure_dns_works(custom_doh_url=None):
    """Whether secure DNS answers now. The answer comes over verified TLS, so a
    network that intercepts connections cannot fake it."""
    outcome, _data = _doh_lookup(
        "example.com", "A", _DNS_TYPE_A, _NoLog(), optional=True,
        deadline=time.monotonic() + RESOLVE_BUDGET, custom_doh_url=custom_doh_url)
    return outcome != _DNS_TRANSPORT_FAIL


def resolve_doh(hostname, use_doh, log_q, custom_doh_url=None,
                allow_fallback=False, private_ok=False):
    """Resolve `hostname` to a single reachable IP for an outbound connection.

    Delegates the resolution chain to `_resolve_name`, then applies the
    address-family routability gate to the result so the caller never commits a
    socket to an address whose family has no route on this host (an AAAA-only
    target on an IPv4-only network is the reference case). An explicit IP
    literal is honored as given — the user chose it, so it is not second-
    guessed. The gate is a transport check layered *around* resolution; it
    leaves the DNS-trust invariants below completely untouched.
    """
    if _is_ip(hostname):
        return hostname
    _check_name(hostname)
    listed = _hosts_names().get(hostname.rstrip(".").lower())
    if use_doh:
        if listed is not None:
            _refuse_blocked(hostname, listed)
            return listed
        if _is_local_name(hostname):
            return _system_lookup(hostname)
    ip = _resolve_shared(hostname, use_doh, log_q, custom_doh_url,
                         allow_fallback)
    ips = ip if isinstance(ip, tuple) else (ip,)
    _refuse_blocked(hostname, ips[0])
    if not (private_ok or listed or _is_local_name(hostname)):
        ips = _public_only(hostname, ips, secure=use_doh)
    ip = ips[0]
    return _routable_or_raise(hostname, ip, log_q)


_inflight: "dict[tuple, Future]" = {}


def _resolve_shared(hostname, use_doh, log_q, custom_doh_url,
                    allow_fallback=False):
    """Run one lookup per name at a time. A page opening many connections to
    one host shares a single lookup, including its failure."""
    key = (hostname, use_doh, custom_doh_url, allow_fallback)
    return _shared(key, lambda: _resolve_name(hostname, use_doh, log_q,
                                               custom_doh_url, allow_fallback))


def _check_resume():
    # Workers can resume before the main loop. Recheck under the cache lock
    # so simultaneous requests after wake invalidate the old answers once.
    if networks.suspended_seconds() - _sleep_offset > 1:
        clear_caches(resume_only=True)


_SETTLE_SECS = 0.1      # before a lookup starts for the third time or more


class _Abandoned(OSError):
    """The network changed while this lookup was running."""


def _finish(pending, result=None, error=None):
    # An abandoned lookup may still end one day; nobody waits for it by then.
    with contextlib.suppress(InvalidStateError):
        if error is not None:
            pending.set_exception(error)
        else:
            pending.set_result(result)


def _run_lookup(scoped, pending, lookup):
    _lookup_network.set(scoped[0])
    result = error = None
    try:
        result = lookup()
    except BaseException as exc:
        error = exc
    with _dns_lock:
        if _inflight.get(scoped) is pending:
            del _inflight[scoped]
    _finish(pending, result, error)


def _shared(key, lookup):
    # Each lookup has a thread of its own, so that nobody waits for one that is
    # stuck on a network that is gone: clear_caches() abandons those, and they
    # start again here. The desktop reports one change several times, the last
    # maybe only once the new network works. So a lookup abandoned after its
    # time is up still gets one more try.
    # So does one that failed for want of a network which is back by now.
    deadline = time.monotonic() + RESOLVE_BUDGET
    interrupted = 0
    while True:
        last = interrupted > 1 and time.monotonic() >= deadline
        if interrupted > 1:
            time.sleep(_SETTLE_SECS)
        _check_resume()
        no_network = offline()
        with _dns_lock:
            network = _network
            scoped = (network, key)
            pending = _inflight.get(scoped)
            if pending is None:
                pending = Future()
                pending.no_network = no_network
                threading.Thread(target=_run_lookup, args=(scoped, pending, lookup),
                                 name="lookup", daemon=True).start()
                _inflight[scoped] = pending
        try:
            result = pending.result()
        except OSError:
            _check_resume()
            if network == _network and (not pending.no_network or offline()):
                raise
        else:
            _check_resume()
            if network == _network:
                return result
        if last:
            raise problems.mark(
                socket.gaierror(socket.EAI_AGAIN, "Network changed during DNS lookup"),
                problems.NETWORK_CHANGED)
        interrupted += 1


def _resolve_name(hostname, use_doh, log_q, custom_doh_url=None,
                  allow_fallback=False):
    """Return one address or a tuple of secure DNS candidates.

    DoH only, unless `allow_fallback` adds ordinary DNS behind it:

    DoH → public UDP → public TCP → AAAA → system DNS. Prefers IPv4;
    falls back to IPv6 for hosts that publish only AAAA.

    DoH answers arrive over verified TLS, so an authoritative negative from
    DoH ends the chain immediately: NXDOMAIN raises at once, and NODATA on
    the A query skips the pointless UDP/TCP A fallbacks and goes straight to
    AAAA. Unauthenticated negatives (plain UDP/TCP) never terminate the
    chain — a hostile network could inject them. The whole call is bounded
    by RESOLVE_BUDGET so a dead name cannot hang the calling CONNECT for
    many seconds.
    """
    if _is_ip(hostname):
        return hostname
    if not use_doh:
        return _system_lookup(hostname)

    cache_key = (hostname, custom_doh_url, allow_fallback)
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached
    neg = _neg_cache_get(cache_key)
    if neg is not None:
        log_q.put(("DEBUG", f"DNS negative cache hit for {hostname} ({neg})"))
        raise _negative_error(hostname, neg)

    if custom_doh_url:
        # A selected custom resolver is exclusive: if it fails, do not leak
        # the queried hostname to the built-in public UDP/TCP fallback list.
        deadline = time.monotonic() + RESOLVE_BUDGET
        a_outcome, a_data = _doh_lookup(
            hostname, "A", _DNS_TYPE_A, log_q, deadline=deadline,
            custom_doh_url=custom_doh_url)
        if a_outcome == _DNS_OK:
            ip, ttl = a_data
            _cache_put(cache_key, ip, ttl)
            return ip
        if a_outcome == _DNS_NXDOMAIN:
            _neg_cache_put(cache_key, "nxdomain", a_data)
            raise _negative_error(hostname, "nxdomain")
        if a_outcome == _DNS_SERVFAIL:
            _neg_cache_put(cache_key, "servfail", a_data)
            raise _negative_error(hostname, "servfail")
        if a_outcome == _DNS_NODATA:
            aaaa_outcome, aaaa_data = _doh_lookup(
                hostname, "AAAA", _DNS_TYPE_AAAA, log_q, deadline=deadline,
                custom_doh_url=custom_doh_url)
            if aaaa_outcome == _DNS_OK:
                ip, ttl = aaaa_data
                _cache_put(cache_key, ip, ttl)
                return ip
            if aaaa_outcome == _DNS_NXDOMAIN:
                _neg_cache_put(cache_key, "nxdomain", aaaa_data)
                raise _negative_error(hostname, "nxdomain")
            if aaaa_outcome == _DNS_SERVFAIL:
                _neg_cache_put(cache_key, "servfail", aaaa_data)
                raise _negative_error(hostname, "servfail")
            if aaaa_outcome == _DNS_NODATA:
                _neg_cache_put(cache_key, "noaddr", min(a_data, aaaa_data))
                raise _negative_error(hostname, "noaddr")
        raise _lookup_error(hostname)

    deadline = time.monotonic() + RESOLVE_BUDGET
    # The A-side DoH pass gets at most half the budget, so a silently
    # dropped DoH path always leaves room for the UDP/TCP bypass stages.
    a_deadline = (time.monotonic() + RESOLVE_BUDGET / 2 if allow_fallback
                  else deadline)

    # 1) DoH A — fragmented ClientHello to bypass DPI on resolver IPs.
    a_outcome, a_data = _doh_lookup(hostname, "A", _DNS_TYPE_A, log_q,
                                    deadline=a_deadline)
    if a_outcome == _DNS_OK:
        ip, ttl = a_data
        _cache_put(cache_key, ip, ttl)
        return ip
    if a_outcome == _DNS_NXDOMAIN:
        # Authoritative, authenticated "no such name" — applies to every
        # record type, so no fallback can change the answer. Fail fast.
        _neg_cache_put(cache_key, "nxdomain", a_data)
        log_q.put(("DEBUG", f"DoH NXDOMAIN for {hostname} — failing fast, no fallback"))
        raise _negative_error(hostname, "nxdomain")

    if a_outcome == _DNS_SERVFAIL:
        # Two resolvers agree. Ordinary DNS must not override it either: a bad
        # signature is exactly what a forged answer would cause.
        _neg_cache_put(cache_key, "servfail", a_data)
        raise _negative_error(hostname, "servfail")

    a_nodata = a_outcome == _DNS_NODATA
    if a_nodata:
        # The name exists but has no IPv4 — asking UDP/TCP for an A record
        # is pointless; go straight to the AAAA path.
        log_q.put(("DEBUG", f"DoH NODATA for {hostname} (A) — skipping to AAAA"))
    elif not allow_fallback:
        # Ordinary DNS is readable by the network, so it is never used
        # unless the user chose to allow it.
        raise _lookup_error(hostname)
    elif _outdated():
        # Nobody waits for this any more, so ordinary DNS need not see it.
        raise _Abandoned("Network changed during DNS lookup")
    elif offline():
        # Public DNS is out of reach too. The system may still know names on a
        # network that has no internet access.
        try:
            return _system_lookup(hostname)
        except socket.gaierror as exc:
            raise _no_network_error(hostname) from exc
    else:
        log_q.put(events.make("dns_to_public", host=hostname))

        # 2) Plain UDP DNS A to public resolvers.
        udp_a = _resolve_via_public_udp(hostname, log_q, qtype=_DNS_TYPE_A,
                                        deadline=deadline)
        if udp_a is not None:
            ip, ttl = udp_a
            _cache_put(cache_key, ip, ttl)
            log_q.put(events.make("resolved_udp", host=hostname, ip=ip))
            return ip

        # 3) Plain TCP DNS A — ISPs that rewrite UDP/53 often leave TCP/53 alone.
        tcp_a = _resolve_via_public_tcp(hostname, log_q, qtype=_DNS_TYPE_A,
                                        deadline=deadline)
        if tcp_a is not None:
            ip, ttl = tcp_a
            _cache_put(cache_key, ip, ttl)
            log_q.put(events.make("resolved_tcp", host=hostname, ip=ip))
            return ip

    # 4) AAAA — IPv6-only hosts (e.g. ipv6.msftconnecttest.com).
    aaaa_outcome, aaaa_data = _doh_lookup(hostname, "AAAA", _DNS_TYPE_AAAA, log_q,
                                          deadline=deadline)
    if aaaa_outcome == _DNS_OK:
        ip, ttl = aaaa_data
        _cache_put(cache_key, ip, ttl)
        log_q.put(events.make("resolved_v6", host=hostname, ip=ip))
        return ip
    if aaaa_outcome == _DNS_NXDOMAIN:
        # RCODE 3 covers the whole name, not just AAAA — fail fast.
        _neg_cache_put(cache_key, "nxdomain", aaaa_data)
        log_q.put(("DEBUG", f"DoH NXDOMAIN for {hostname} — failing fast, no fallback"))
        raise _negative_error(hostname, "nxdomain")
    if aaaa_outcome == _DNS_SERVFAIL:
        _neg_cache_put(cache_key, "servfail", aaaa_data)
        raise _negative_error(hostname, "servfail")
    if aaaa_outcome == _DNS_NODATA and a_nodata:
        # Both families authoritatively answered: the name exists but has
        # neither an A nor an AAAA record. Nothing below can change that.
        _neg_cache_put(cache_key, "noaddr", min(a_data, aaaa_data))
        log_q.put(("DEBUG", f"DoH NODATA for {hostname} (A and AAAA) — no usable address"))
        raise _negative_error(hostname, "noaddr")
    if not allow_fallback:
        raise _lookup_error(hostname)
    # An AAAA NODATA while the A pass transport-failed is NOT conclusive —
    # the A side was never authoritatively answered — so keep falling back.
    udp_aaaa = _resolve_via_public_udp(hostname, log_q, qtype=_DNS_TYPE_AAAA,
                                       deadline=deadline)
    if udp_aaaa is not None:
        ip, ttl = udp_aaaa
        _cache_put(cache_key, ip, ttl)
        log_q.put(events.make("resolved_v6_udp", host=hostname, ip=ip))
        return ip
    tcp_aaaa = _resolve_via_public_tcp(hostname, log_q, qtype=_DNS_TYPE_AAAA,
                                       deadline=deadline)
    if tcp_aaaa is not None:
        ip, ttl = tcp_aaaa
        _cache_put(cache_key, ip, ttl)
        log_q.put(events.make("resolved_v6_tcp", host=hostname, ip=ip))
        return ip

    log_q.put(events.make("dns_to_system", host=hostname))

    # 5) Last resort — system resolver. getaddrinfo also sees AAAA, so
    #    AAAA-only hosts still resolve here. getaddrinfo cannot be
    #    timeboxed, so it only runs while the budget lasts; past the
    #    deadline, surface the failure instead of hanging.
    if time.monotonic() >= deadline:
        log_q.put(("DEBUG", f"DNS budget exhausted for {hostname} — skipping system resolver"))
        raise socket.gaierror(
            getattr(socket, "EAI_AGAIN", -3),
            f"could not resolve {hostname} within {RESOLVE_BUDGET:.0f}s")
    return _system_lookup(hostname)


def ipv6_available():
    return _family_usable(socket.AF_INET6)


def connection_targets(host, secure, log_q, url, fallback, private_ok=False):
    """Return initial addresses and whether a secure AAAA query is useful.
    `private_ok` lets a public name lead to a device on this network."""
    if _is_ip(host):
        return (host,), False
    _check_name(host)
    listed = _hosts_names().get(host.rstrip(".").lower())
    if secure and listed:
        _refuse_blocked(host, listed)
        return (listed,), False
    if not secure or _is_local_name(host):
        info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = tuple(dict.fromkeys(sa[0] for family, _, _, _, sa in info
                                  if family in (socket.AF_INET, socket.AF_INET6)))
        if not ips:
            raise problems.mark(socket.gaierror(f"no usable address for {host}"),
                                problems.NO_ADDRESS)
        _refuse_blocked(host, ips[0])
        if not (private_ok or listed or _is_local_name(host)):
            ips = _public_only(host, ips, secure=False)
        return ips, False

    result = _resolve_shared(host, True, log_q, url, fallback)
    ips = result if isinstance(result, tuple) else (result,)
    _refuse_blocked(host, ips[0])
    if not private_ok:
        ips = _public_only(host, ips)
    if _skip_unroutable(ips[0]):
        if ":" in ips[0]:
            raise _no_route_error(host, ips[0])
        return (), True
    return ips, ":" not in ips[0]


def ipv6_targets(host, url, log_q, deadline, private_ok=False):
    """Recovery lookups use only the selected secure DNS policy."""
    key = ("AAAA", host, url, False)

    def lookup():
        cached = _cache_get(key)
        if cached is not None:
            return cached
        outcome, data = _doh_lookup(host, "AAAA", _DNS_TYPE_AAAA, log_q,
                                    deadline=deadline, custom_doh_url=url, optional=True)
        if outcome == _DNS_OK:
            ips, ttl = data
            result = ips if isinstance(ips, tuple) else (ips,)
            result = tuple(ip for ip in result if ip != "::")
            _cache_put(key, result, ttl)
            return result
        if outcome in (_DNS_NODATA, _DNS_SERVFAIL):
            _cache_put(key, (), data)
        return ()

    ips = _shared(key, lookup)
    return ips if private_ok else _public_only(host, ips)

"""Find the address of a name: whom to ask, in which order, and when to stop.

The parts have files of their own: `dns_secure.py` and `dns_plain.py` ask,
`dns_message.py` reads the answers, `dns_rules.py` refuses some, `dns_state.py`
remembers them, and `routes.py` knows which addresses can be reached at all.
"""
from __future__ import annotations

import socket
import threading
import time
from concurrent.futures import Future

from helloshard import (
    dns_message, dns_plain, dns_rules, dns_secure, dns_state, events, problems, routes)
from helloshard.config import RESOLVE_BUDGET


def _secure_dns_error(hostname):
    return problems.mark(socket.gaierror(
        getattr(socket, "EAI_AGAIN", -3),
        f"secure DNS unavailable for {hostname}; no other DNS was used"), problems.SECURE_DNS)


def _no_network_error(hostname):
    return problems.mark(socket.gaierror(
        getattr(socket, "EAI_AGAIN", -3),
        f"no network connection to look up {hostname}"), problems.NO_NETWORK)


def _lookup_error(hostname):
    return (_no_network_error if routes.offline() else _secure_dns_error)(hostname)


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


def _system_lookup(hostname):
    info = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    for family in (socket.AF_INET, socket.AF_INET6):
        for fam, _t, _p, _c, sa in info:
            if fam == family:
                return sa[0]
    raise problems.mark(socket.gaierror(f"no usable address for {hostname}"),
                        problems.NO_ADDRESS)


def _routable_or_raise(hostname, ip, log_q):
    """Gate a *resolved target* address on address-family routability.

    Returns `ip` unchanged when its family has a usable route on this host — or
    when the route state is inconclusive (neither family probes usable → fail
    open, exactly as `routes.skip_unroutable`). Raises a clean `_no_route_error` when
    the address is in a family with no route while the OTHER family works, e.g.
    an AAAA-only host on an IPv4-only network. This makes target-address
    selection route-aware so an unreachable family is never committed to a
    socket: the caller gets a prompt "no reachable address" instead of a
    mid-connect WSAENETUNREACH (WinError 10051) that would otherwise escape.

    This is a transport-reachability check only. It consults the same route
    probe used to skip unroutable resolver endpoints — never the DNS-trust
    state — so it neither reclassifies an authoritative negative nor triggers
    any fallback to an unverified resolution path."""
    if routes.skip_unroutable(ip):
        log_q.put(("DEBUG",
                   f"{hostname} -> {ip}: address family has no route on this "
                   f"host — no reachable address"))
        raise _no_route_error(hostname, ip)
    return ip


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
    if dns_rules.is_ip(hostname):
        return hostname
    dns_rules.check_name(hostname)
    listed = dns_rules.hosts_names().get(hostname.rstrip(".").lower())
    if use_doh:
        if listed is not None:
            dns_rules.refuse_blocked(hostname, listed)
            return listed
        if dns_rules.is_local_name(hostname):
            return _system_lookup(hostname)
    ip = _resolve_shared(hostname, use_doh, log_q, custom_doh_url,
                         allow_fallback)
    ips = ip if isinstance(ip, tuple) else (ip,)
    dns_rules.refuse_blocked(hostname, ips[0])
    if not (private_ok or listed or dns_rules.is_local_name(hostname)):
        ips = dns_rules.public_only(hostname, ips, secure=use_doh)
    ip = ips[0]
    return _routable_or_raise(hostname, ip, log_q)


def _resolve_shared(hostname, use_doh, log_q, custom_doh_url,
                    allow_fallback=False):
    """Run one lookup per name at a time. A page opening many connections to
    one host shares a single lookup, including its failure."""
    key = (hostname, use_doh, custom_doh_url, allow_fallback)
    return _shared(key, lambda: _resolve_name(hostname, use_doh, log_q,
                                              custom_doh_url, allow_fallback))


_SETTLE_SECS = 0.1      # before a lookup starts for the third time or more


def _run_lookup(scoped, pending, lookup):
    dns_state.lookup_network.set(scoped[0])
    result = error = None
    try:
        result = lookup()
    except BaseException as exc:
        error = exc
    with dns_state.lock:
        if dns_state.inflight.get(scoped) is pending:
            del dns_state.inflight[scoped]
    dns_state.finish(pending, result, error)


def _shared(key, lookup):
    # Each lookup has a thread of its own, so that nobody waits for one that is
    # stuck on a network that is gone: dns_state.clear_caches() abandons those, and they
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
        dns_state.check_resume()
        no_network = routes.offline()
        with dns_state.lock:
            network = dns_state.network
            scoped = (network, key)
            pending = dns_state.inflight.get(scoped)
            if pending is None:
                pending = Future()
                pending.no_network = no_network
                threading.Thread(target=_run_lookup, args=(scoped, pending, lookup),
                                 name="lookup", daemon=True).start()
                dns_state.inflight[scoped] = pending
        try:
            result = pending.result()
        except OSError:
            dns_state.check_resume()
            if network == dns_state.network and (not pending.no_network or routes.offline()):
                raise
        else:
            dns_state.check_resume()
            if network == dns_state.network:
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
    if dns_rules.is_ip(hostname):
        return hostname
    if not use_doh:
        return _system_lookup(hostname)

    cache_key = (hostname, custom_doh_url, allow_fallback)
    cached = dns_state.cache_get(cache_key)
    if cached is not None:
        return cached
    neg = dns_state.neg_cache_get(cache_key)
    if neg is not None:
        log_q.put(("DEBUG", f"DNS negative cache hit for {hostname} ({neg})"))
        raise _negative_error(hostname, neg)

    if custom_doh_url:
        # A selected custom resolver is exclusive: if it fails, do not leak
        # the queried hostname to the built-in public UDP/TCP fallback list.
        deadline = time.monotonic() + RESOLVE_BUDGET
        a_outcome, a_data = dns_secure.doh_lookup(
            hostname, "A", dns_message.TYPE_A, log_q, deadline=deadline,
            custom_doh_url=custom_doh_url)
        if a_outcome == dns_message.OK:
            ip, ttl = a_data
            dns_state.cache_put(cache_key, ip, ttl)
            return ip
        if a_outcome == dns_message.NXDOMAIN:
            dns_state.neg_cache_put(cache_key, "nxdomain", a_data)
            raise _negative_error(hostname, "nxdomain")
        if a_outcome == dns_message.SERVFAIL:
            dns_state.neg_cache_put(cache_key, "servfail", a_data)
            raise _negative_error(hostname, "servfail")
        if a_outcome == dns_message.NODATA:
            aaaa_outcome, aaaa_data = dns_secure.doh_lookup(
                hostname, "AAAA", dns_message.TYPE_AAAA, log_q, deadline=deadline,
                custom_doh_url=custom_doh_url)
            if aaaa_outcome == dns_message.OK:
                ip, ttl = aaaa_data
                dns_state.cache_put(cache_key, ip, ttl)
                return ip
            if aaaa_outcome == dns_message.NXDOMAIN:
                dns_state.neg_cache_put(cache_key, "nxdomain", aaaa_data)
                raise _negative_error(hostname, "nxdomain")
            if aaaa_outcome == dns_message.SERVFAIL:
                dns_state.neg_cache_put(cache_key, "servfail", aaaa_data)
                raise _negative_error(hostname, "servfail")
            if aaaa_outcome == dns_message.NODATA:
                dns_state.neg_cache_put(cache_key, "noaddr", min(a_data, aaaa_data))
                raise _negative_error(hostname, "noaddr")
        raise _lookup_error(hostname)

    deadline = time.monotonic() + RESOLVE_BUDGET
    # The A-side DoH pass gets at most half the budget, so a silently
    # dropped DoH path always leaves room for the UDP/TCP bypass stages.
    a_deadline = (time.monotonic() + RESOLVE_BUDGET / 2 if allow_fallback
                  else deadline)

    # 1) DoH A — fragmented ClientHello to bypass DPI on resolver IPs.
    a_outcome, a_data = dns_secure.doh_lookup(hostname, "A", dns_message.TYPE_A, log_q,
                                              deadline=a_deadline)
    if a_outcome == dns_message.OK:
        ip, ttl = a_data
        dns_state.cache_put(cache_key, ip, ttl)
        return ip
    if a_outcome == dns_message.NXDOMAIN:
        # Authoritative, authenticated "no such name" — applies to every
        # record type, so no fallback can change the answer. Fail fast.
        dns_state.neg_cache_put(cache_key, "nxdomain", a_data)
        log_q.put(("DEBUG", f"DoH NXDOMAIN for {hostname} — failing fast, no fallback"))
        raise _negative_error(hostname, "nxdomain")

    if a_outcome == dns_message.SERVFAIL:
        # Two resolvers agree. Ordinary DNS must not override it either: a bad
        # signature is exactly what a forged answer would cause.
        dns_state.neg_cache_put(cache_key, "servfail", a_data)
        raise _negative_error(hostname, "servfail")

    a_nodata = a_outcome == dns_message.NODATA
    if a_nodata:
        # The name exists but has no IPv4 — asking UDP/TCP for an A record
        # is pointless; go straight to the AAAA path.
        log_q.put(("DEBUG", f"DoH NODATA for {hostname} (A) — skipping to AAAA"))
    elif not allow_fallback:
        # Ordinary DNS is readable by the network, so it is never used
        # unless the user chose to allow it.
        raise _lookup_error(hostname)
    elif dns_state.outdated():
        # Nobody waits for this any more, so ordinary DNS need not see it.
        raise dns_state.Abandoned("Network changed during DNS lookup")
    elif routes.offline():
        # Public DNS is out of reach too. The system may still know names on a
        # network that has no internet access.
        try:
            return _system_lookup(hostname)
        except socket.gaierror as exc:
            raise _no_network_error(hostname) from exc
    else:
        log_q.put(events.make("dns_to_public", host=hostname))

        # 2) Plain UDP DNS A to public resolvers.
        udp_a = dns_plain.resolve_via_public_udp(hostname, log_q, qtype=dns_message.TYPE_A,
                                                 deadline=deadline)
        if udp_a is not None:
            ip, ttl = udp_a
            dns_state.cache_put(cache_key, ip, ttl)
            log_q.put(events.make("resolved_udp", host=hostname, ip=ip))
            return ip

        # 3) Plain TCP DNS A — ISPs that rewrite UDP/53 often leave TCP/53 alone.
        tcp_a = dns_plain.resolve_via_public_tcp(hostname, log_q, qtype=dns_message.TYPE_A,
                                                 deadline=deadline)
        if tcp_a is not None:
            ip, ttl = tcp_a
            dns_state.cache_put(cache_key, ip, ttl)
            log_q.put(events.make("resolved_tcp", host=hostname, ip=ip))
            return ip

    # 4) AAAA — IPv6-only hosts (e.g. ipv6.msftconnecttest.com).
    aaaa_outcome, aaaa_data = dns_secure.doh_lookup(hostname, "AAAA", dns_message.TYPE_AAAA, log_q,
                                                    deadline=deadline)
    if aaaa_outcome == dns_message.OK:
        ip, ttl = aaaa_data
        dns_state.cache_put(cache_key, ip, ttl)
        log_q.put(events.make("resolved_v6", host=hostname, ip=ip))
        return ip
    if aaaa_outcome == dns_message.NXDOMAIN:
        # RCODE 3 covers the whole name, not just AAAA — fail fast.
        dns_state.neg_cache_put(cache_key, "nxdomain", aaaa_data)
        log_q.put(("DEBUG", f"DoH NXDOMAIN for {hostname} — failing fast, no fallback"))
        raise _negative_error(hostname, "nxdomain")
    if aaaa_outcome == dns_message.SERVFAIL:
        dns_state.neg_cache_put(cache_key, "servfail", aaaa_data)
        raise _negative_error(hostname, "servfail")
    if aaaa_outcome == dns_message.NODATA and a_nodata:
        # Both families authoritatively answered: the name exists but has
        # neither an A nor an AAAA record. Nothing below can change that.
        dns_state.neg_cache_put(cache_key, "noaddr", min(a_data, aaaa_data))
        log_q.put(("DEBUG", f"DoH NODATA for {hostname} (A and AAAA) — no usable address"))
        raise _negative_error(hostname, "noaddr")
    if not allow_fallback:
        raise _lookup_error(hostname)
    # An AAAA NODATA while the A pass transport-failed is NOT conclusive —
    # the A side was never authoritatively answered — so keep falling back.
    udp_aaaa = dns_plain.resolve_via_public_udp(hostname, log_q, qtype=dns_message.TYPE_AAAA,
                                                deadline=deadline)
    if udp_aaaa is not None:
        ip, ttl = udp_aaaa
        dns_state.cache_put(cache_key, ip, ttl)
        log_q.put(events.make("resolved_v6_udp", host=hostname, ip=ip))
        return ip
    tcp_aaaa = dns_plain.resolve_via_public_tcp(hostname, log_q, qtype=dns_message.TYPE_AAAA,
                                                deadline=deadline)
    if tcp_aaaa is not None:
        ip, ttl = tcp_aaaa
        dns_state.cache_put(cache_key, ip, ttl)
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
    return routes.family_usable(socket.AF_INET6)


def connection_targets(host, secure, log_q, url, fallback, private_ok=False):
    """Return initial addresses and whether a secure AAAA query is useful.
    `private_ok` lets a public name lead to a device on this network."""
    if dns_rules.is_ip(host):
        return (host,), False
    dns_rules.check_name(host)
    listed = dns_rules.hosts_names().get(host.rstrip(".").lower())
    if secure and listed:
        dns_rules.refuse_blocked(host, listed)
        return (listed,), False
    if not secure or dns_rules.is_local_name(host):
        info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = tuple(dict.fromkeys(sa[0] for family, _, _, _, sa in info
                                  if family in (socket.AF_INET, socket.AF_INET6)))
        if not ips:
            raise problems.mark(socket.gaierror(f"no usable address for {host}"),
                                problems.NO_ADDRESS)
        dns_rules.refuse_blocked(host, ips[0])
        if not (private_ok or listed or dns_rules.is_local_name(host)):
            ips = dns_rules.public_only(host, ips, secure=False)
        return ips, False

    result = _resolve_shared(host, True, log_q, url, fallback)
    ips = result if isinstance(result, tuple) else (result,)
    dns_rules.refuse_blocked(host, ips[0])
    if not private_ok:
        ips = dns_rules.public_only(host, ips)
    if routes.skip_unroutable(ips[0]):
        if ":" in ips[0]:
            raise _no_route_error(host, ips[0])
        return (), True
    return ips, ":" not in ips[0]


def ipv6_targets(host, url, log_q, deadline, private_ok=False):
    """Recovery lookups use only the selected secure DNS policy."""
    key = ("AAAA", host, url, False)

    def lookup():
        cached = dns_state.cache_get(key)
        if cached is not None:
            return cached
        outcome, data = dns_secure.doh_lookup(host, "AAAA", dns_message.TYPE_AAAA, log_q,
                                              deadline=deadline, custom_doh_url=url, optional=True)
        if outcome == dns_message.OK:
            ips, ttl = data
            result = ips if isinstance(ips, tuple) else (ips,)
            result = tuple(ip for ip in result if ip != "::")
            dns_state.cache_put(key, result, ttl)
            return result
        if outcome in (dns_message.NODATA, dns_message.SERVFAIL):
            dns_state.cache_put(key, (), data)
        return ()

    ips = _shared(key, lookup)
    return ips if private_ok else dns_rules.public_only(host, ips)

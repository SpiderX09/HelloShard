"""One question to secure DNS (DNS over HTTPS), and which server gets it."""
from __future__ import annotations

import base64
import ssl
import time
from urllib.parse import urlsplit

from helloshard import __version__, dns_message, dns_rules, dns_state, events, routes
from helloshard.config import (
    DOH_ATTEMPT_TIMEOUT, DOH_SERVERS, DOH_TIMEOUT, MIN_ATTEMPT_SECS, RESOLVE_BUDGET)
from helloshard.doh import get as _fragmented_https_get
from helloshard.i18n import _

# Sent with every DoH request. Built from the package version, so a release
# never ships an old version number here.
USER_AGENT = "Mozilla/5.0 HelloShard/" + __version__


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


def doh_lookup(hostname, qtype_name, qtype_num, log_q, deadline=None,
               custom_doh_url=None, optional=False):
    """One DoH pass over the configured servers. Returns (outcome, data).

    Stops at the FIRST authoritative answer — positive, NXDOMAIN or NODATA —
    because DoH runs over verified TLS to a known resolver IP, so a clean
    answer can be trusted (a MITM fails certificate verification, which is
    counted separately below). Servers that transport-fail are skipped; only
    when no server produced a trustworthy reply does the whole pass report
    dns_message.TRANSPORT_FAIL, and only then may the caller fall back to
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
    with dns_state.lock:
        if not dns_state.outdated():
            dns_state.recovery.asked(began)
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
        servers.sort(key=lambda entry: (dns_state.doh_failed_at.get(entry[0], 0.0)
                                        if dns_state.doh_demoted(entry[0]) else -1.0))

    for srv, server_host, port, tls_hostname, host_header, path in servers:
        if dns_state.outdated():
            raise dns_state.Abandoned("Network changed during DNS lookup")
        # Endpoint paths and queries identify profiles. Keep them in the
        # transport and cache keys, outside Activity and its clipboard export.
        display = "custom resolver" if custom_doh_url else srv
        try:
            if dns_rules.is_ip(server_host) and routes.skip_unroutable(server_host):
                continue
            timeout = DOH_TIMEOUT if custom_doh_url else DOH_ATTEMPT_TIMEOUT
            if deadline is not None:
                timeout = min(timeout, deadline - time.monotonic())
                if timeout < MIN_ATTEMPT_SECS:
                    break

            # RFC 8484 §4.1: id SHOULD be 0 for HTTP cache friendliness.
            tid = 0
            pkt = dns_message.build_query(hostname, tid, qtype_num)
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
                dns_state.doh_mark(srv, False)
                continue
            outcome, data = dns_message.parse_response(body, tid, qtype_num, pkt[12:], True)
            dns_state.doh_mark(srv, outcome != dns_message.TRANSPORT_FAIL)
            if outcome == dns_message.SERVFAIL:
                # The resolver works; the site's own DNS does not, often because
                # its DNSSEC signatures are broken. A second one may know better.
                servfails += 1
                log_q.put(("DEBUG", f"DoH  {hostname} {qtype_name}: SERVFAIL  [{display}]"))
                if servfails == 2:
                    break
                continue
            if outcome == dns_message.OK:
                ip, ttl = data
                log_q.put(("DEBUG",
                           f"DoH  {hostname} {qtype_name} -> {ip}  [{display}]"))
                dns_state.note_doh(True, began)
                return dns_message.OK, (ip, max(int(ttl), 30))
            if outcome == dns_message.NXDOMAIN or outcome == dns_message.NODATA:
                # Authoritative negative over authenticated TLS — trustworthy,
                # so it ends the pass just like a positive answer would.
                label = "NXDOMAIN" if outcome == dns_message.NXDOMAIN else "NODATA"
                log_q.put(("DEBUG",
                           f"DoH  {hostname} {qtype_name}: {label} "
                           f"(authoritative)  [{display}]"))
                dns_state.note_doh(True, began)
                return outcome, data
            continue  # transport-level failure from this server — try next
        except ssl.SSLCertVerificationError as e:
            # A cert that fails verification is a distinct signal from a DPI
            # reset/timeout: the resolver either rotated to a cert without an
            # IP SAN, or the TLS connection is being intercepted by a MITM CA
            # trusted on this machine. Counted so the pass can flag it loudly.
            cert_failures += 1
            dns_state.doh_mark(srv, False)
            log_q.put(("DEBUG",
                       f"DoH  {display}: certificate verification failed"))
            last_err = e
        except Exception as e:
            log_q.put(("DEBUG",
                       f"DoH  {display} failed for {hostname} ({qtype_name}): "
                       f"{type(e).__name__}"))
            dns_state.doh_mark(srv, False)
            last_err = e
    if servfails:
        dns_state.note_doh(True, began)
        if custom_doh_url or servfails == 2:
            return dns_message.SERVFAIL, dns_message.SERVFAIL_TTL
        return dns_message.TRANSPORT_FAIL, None
    if last_err is not None:
        if cert_failures:
            log_q.put(events.make("dns_certificate", count=cert_failures, host=hostname))
        else:
            log_q.put(("DEBUG",
                       f"All DoH servers exhausted for {hostname} "
                       f"({qtype_name}): {type(last_err).__name__}"))
    # Without a network, apps retry many times a second. That says nothing
    # about secure DNS.
    if routes.offline():
        with dns_state.lock:
            dns_state.recovery.no_network()
    elif not optional:
        dns_state.note_doh(False)
    return dns_message.TRANSPORT_FAIL, None


class _NoLog:
    def put(self, _event):
        pass


def secure_dns_works(custom_doh_url=None):
    """Whether secure DNS answers now. The answer comes over verified TLS, so a
    network that intercepts connections cannot fake it."""
    outcome, _data = doh_lookup(
        "example.com", "A", dns_message.TYPE_A, _NoLog(), optional=True,
        deadline=time.monotonic() + RESOLVE_BUDGET, custom_doh_url=custom_doh_url)
    return outcome != dns_message.TRANSPORT_FAIL

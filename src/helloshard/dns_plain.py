"""Ordinary DNS, asked of public servers: the fallback for when secure DNS is
blocked, and only if the user allows it. The network can read and forge it."""
from __future__ import annotations

import secrets
import socket
import struct
import time

from helloshard import dns_message, routes
from helloshard.config import MIN_ATTEMPT_SECS, PLAIN_DNS_SERVERS, UDP_DNS_TIMEOUT

# ── Over UDP (RFC 1035) ───────────────────────────────────────────────────────
def _udp_dns_query(hostname, server_ip, qtype=dns_message.TYPE_A, timeout=UDP_DNS_TIMEOUT):
    """Send one A/AAAA query over UDP/53; returns a dns_message.parse_response tuple."""
    tid = secrets.randbits(16)
    pkt = dns_message.build_query(hostname, tid, qtype)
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
        return dns_message.TRANSPORT_FAIL, None
    finally:
        try: s.close()
        except OSError: pass
    return dns_message.parse_response(resp, tid, qtype)


def resolve_via_public_udp(hostname, log_q, qtype=dns_message.TYPE_A, deadline=None):
    """Try plain UDP DNS against public resolvers. Returns (ip, ttl) or None.

    Trust boundary: answers on UDP/53 are unauthenticated, so a negative
    (NXDOMAIN/NODATA) here may be a spoofed injection from a hostile network
    and must NOT end the resolution chain — it is treated like any other
    failure and the next server is tried.
    """
    for srv in PLAIN_DNS_SERVERS:
        if routes.skip_unroutable(srv):
            continue
        timeout = UDP_DNS_TIMEOUT
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout < MIN_ATTEMPT_SECS:
                break
        outcome, data = _udp_dns_query(hostname, srv, qtype=qtype, timeout=timeout)
        if outcome == dns_message.OK:
            ip, ttl = data
            log_q.put(("DEBUG", f"UDP-DNS  {hostname} -> {ip}  [{srv}]"))
            return ip, max(int(ttl), 30)
        elif outcome in (dns_message.NXDOMAIN, dns_message.NODATA):
            log_q.put(("DEBUG", f"UDP-DNS  {srv}: unauthenticated negative for {hostname} — ignored"))
        else:
            log_q.put(("DEBUG", f"UDP-DNS  {srv} failed for {hostname}"))
    return None


# ── Over TCP (RFC 7766) — for when UDP/53 is intercepted ──────────────────────
# Some ISPs rewrite responses on UDP/53 to public resolvers but pass TCP/53
# through untouched. Wire format: 2-byte big-endian length prefix + DNS msg.


def _tcp_dns_query(hostname, server_ip, qtype=dns_message.TYPE_A, timeout=UDP_DNS_TIMEOUT):
    """Send one A/AAAA query over TCP/53; returns a dns_message.parse_response tuple."""
    tid = secrets.randbits(16)
    pkt = dns_message.build_query(hostname, tid, qtype)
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
                return dns_message.TRANSPORT_FAIL, None
            head += chunk
        resp_len = struct.unpack(">H", head)[0]
        body = b""
        while len(body) < resp_len:
            chunk = s.recv(resp_len - len(body))
            if not chunk:
                return dns_message.TRANSPORT_FAIL, None
            body += chunk
    except OSError:
        return dns_message.TRANSPORT_FAIL, None
    finally:
        try: s.close()
        except OSError: pass
    return dns_message.parse_response(body, tid, qtype)


def resolve_via_public_tcp(hostname, log_q, qtype=dns_message.TYPE_A, deadline=None):
    """Try plain TCP DNS against public resolvers. Returns (ip, ttl) or None.

    Trust boundary: same as the UDP pass — an unauthenticated negative must
    NOT end the chain, so it is treated as a failure and the next server is
    tried.
    """
    for srv in PLAIN_DNS_SERVERS:
        if routes.skip_unroutable(srv):
            continue
        timeout = UDP_DNS_TIMEOUT
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout < MIN_ATTEMPT_SECS:
                break
        outcome, data = _tcp_dns_query(hostname, srv, qtype=qtype, timeout=timeout)
        if outcome == dns_message.OK:
            ip, ttl = data
            log_q.put(("DEBUG", f"TCP-DNS  {hostname} -> {ip}  [{srv}]"))
            return ip, max(int(ttl), 30)
        elif outcome in (dns_message.NXDOMAIN, dns_message.NODATA):
            log_q.put(("DEBUG", f"TCP-DNS  {srv}: unauthenticated negative for {hostname} — ignored"))
        else:
            log_q.put(("DEBUG", f"TCP-DNS  {srv} failed for {hostname}"))
    return None

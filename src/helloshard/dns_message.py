"""DNS questions and answers as they travel, whichever way they are sent."""
from __future__ import annotations

import socket
import struct

TYPE_A    = 1
TYPE_AAAA = 28
_TYPE_SOA = 6

# DNS lookup outcome classes. The parser distinguishes an authoritative
# negative ("this name does not exist") from a transport-level failure
# ("we never got a trustworthy answer") so the resolver chain can stop
# immediately on the former instead of marching through every fallback.
OK             = 0   # positive answer — payload is (ip, ttl)
NXDOMAIN       = 1   # RCODE 3: the name does not exist (all record types)
NODATA         = 2   # RCODE 0, no answer of the queried type
TRANSPORT_FAIL = 3   # malformed / timeout / no usable reply
SERVFAIL       = 4   # the resolver answered that it could not look it up

# Negative answers are cached with the SOA minimum TTL when the authority
# section provides one (RFC 2308), clamped to these bounds; without a SOA a
# short default keeps dead hosts from being re-queried in a tight loop.
_NEG_TTL_DEFAULT = 30
_NEG_TTL_MIN     = 15
_NEG_TTL_MAX     = 600
SERVFAIL_TTL    = 5     # it may pass, so only spare the browser's quick retries


def build_query(hostname, tid, qtype=TYPE_A):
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
        if rtype == _TYPE_SOA and rdlen >= 22:
            minimum = struct.unpack(">I", buf[off + rdlen - 4:off + rdlen])[0]
            return max(_NEG_TTL_MIN, min(int(min(ttl, minimum)), _NEG_TTL_MAX))
        off += rdlen
    return _NEG_TTL_DEFAULT


def parse_response(buf, expected_tid, want_type=TYPE_A, question=None, collect=False):
    """Classify a DNS response. Returns an (outcome, data) tuple:

      (OK, (ip, ttl))          — first record of want_type found
      (NXDOMAIN, neg_ttl)      — RCODE 3: the name does not exist
      (NODATA, neg_ttl)        — name exists, no record of want_type
      (SERVFAIL, None)         — RCODE 2: the resolver could not find out
                                      (only when `question` is given)
      (TRANSPORT_FAIL, None)   — malformed / mismatched / refused

    NXDOMAIN and NODATA are *authoritative* negatives — whether they may be
    trusted is the caller's decision (DoH yes, plain UDP/TCP no). Never
    raises on malformed or truncated input.
    """
    fail = (TRANSPORT_FAIL, None)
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
        return SERVFAIL, None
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
            family = socket.AF_INET if want_type == TYPE_A else socket.AF_INET6
            if rdlen == (4 if family == socket.AF_INET else 16):
                ip = socket.inet_ntop(family, buf[off:off + rdlen])
                if not collect:
                    return OK, (ip, int(ttl))
                # Only combine records with the same wire owner. Distinct
                # compression encodings conservatively yield fewer candidates.
                if not addresses:
                    first_owner, lifetime = owner, ttl
                if owner == first_owner and len(addresses) < 16 and ip not in addresses:
                    addresses.append(ip)
                    lifetime = min(lifetime, ttl)
        off += rdlen
    if addresses:
        return OK, (tuple(addresses), lifetime)
    if nxdomain:
        return NXDOMAIN, _negative_ttl(buf, off, ns)
    if flags & 0x0200:               # TC: answers truncated — not trustworthy
        return fail
    return NODATA, _negative_ttl(buf, off, ns)

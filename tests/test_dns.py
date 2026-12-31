"""DNS packets: what is sent, and what is made of the replies.

The inputs and results in tests/_golden.json were recorded from the original
command-line program. The code has been moved twice since then.
"""
from __future__ import annotations

import io
import json
import os
import struct

import pytest

import helloshard.dns_message as dns_message
import helloshard.dns_plain as dns_plain
from helloshard import doh

_GOLDEN = json.load(open(
    os.path.join(os.path.dirname(__file__), "_golden.json"), encoding="ascii"))


def _expected(case):
    """Reconstruct the original (outcome, data) tuple from JSON."""
    data = case["data"]
    if isinstance(data, list):
        data = tuple(data)
    return case["outcome"], data


def test_build_dns_query():
    for case in _GOLDEN["build_dns_query"]:
        got = dns_message.build_query(case["host"], case["tid"], case["qtype"])
        assert got.hex() == case["hex"], case


def test_parse_dns_response():
    for case in _GOLDEN["parse_dns_response"]:
        buf = bytes.fromhex(case["buf_hex"])
        got = dns_message.parse_response(buf, case["tid"], case["want_type"])
        assert got == _expected(case), case


def test_parse_dns_rejects_query_form_and_mismatched_question():
    case = next(c for c in _GOLDEN["parse_dns_response"] if c.get("name") == "valid_A")
    packet = bytearray.fromhex(case["buf_hex"])
    packet[2] &= 0x7f  # clear QR: this is a query, not a response
    got = dns_message.parse_response(bytes(packet), case["tid"], case["want_type"])
    assert got[0] == dns_message.TRANSPORT_FAIL

    packet = bytearray.fromhex(case["buf_hex"])
    qtype_offset = dns_message._skip_name(packet, 12)
    packet[qtype_offset:qtype_offset + 2] = (dns_message.TYPE_AAAA).to_bytes(2, "big")
    got = dns_message.parse_response(bytes(packet), case["tid"], case["want_type"])
    assert got[0] == dns_message.TRANSPORT_FAIL


def test_udp_dns_accepts_only_the_selected_resolver(monkeypatch):
    case = next(c for c in _GOLDEN["parse_dns_response"] if c.get("name") == "valid_A")
    response = bytearray.fromhex(case["buf_hex"])
    peer = {}

    class FakeDatagramSocket:
        def __init__(self, *_args):
            pass

        def settimeout(self, _timeout):
            pass

        def connect(self, address):
            peer["address"] = address

        def send(self, query):
            response[:2] = query[:2]

        def recv(self, _size):
            return bytes(response)

        def close(self):
            pass

    monkeypatch.setattr(dns_plain.socket, "socket", FakeDatagramSocket)
    monkeypatch.setattr(dns_plain.secrets, "randbits", lambda _bits: 0x1234)
    outcome, data = dns_plain._udp_dns_query("example.com", "8.8.8.8")
    assert peer["address"] == ("8.8.8.8", 53)
    assert outcome == dns_message.OK
    assert data[0] == "1.2.3.4"


def test_negative_ttl():
    for case in _GOLDEN["negative_ttl"]:
        buf = bytes.fromhex(case["buf_hex"])
        got = dns_message._negative_ttl(buf, case["off"], case["nscount"])
        assert got == case["result"], case


def test_skip_name():
    for case in _GOLDEN["skip_name"]:
        buf = bytes.fromhex(case["buf_hex"])
        got = dns_message._skip_name(buf, case["off"])
        assert got == case["result"], case


def test_parse_http_response():
    for case in _GOLDEN["parse_http_response"]:
        raw = bytes.fromhex(case["raw_hex"])

        class Response:
            def makefile(self, mode):
                return io.BytesIO(raw)

        status, body, _ = doh._read_response(Response())
        assert status == case["status"], case
        assert body.hex() == case["body_hex"], case


def test_doh_rejects_another_question_with_the_same_id_and_type():
    case = next(c for c in _GOLDEN["parse_dns_response"] if c.get("name") == "valid_A")
    reply = bytes.fromhex(case["buf_hex"])
    question = reply[12:dns_message._skip_name(reply, 12) + 4]
    assert dns_message.parse_response(reply, case["tid"], 1, question.upper())[0] == dns_message.OK
    wrong = dns_message.build_query("different.test", case["tid"])[12:]
    assert dns_message.parse_response(reply, case["tid"], 1, wrong)[0] == dns_message.TRANSPORT_FAIL


# ── Replies that are damaged, forged or unusual ──────────────────────────────
from test_dns_chain import address_record, found, negative, record, reply, soa  # noqa: E402

QUERY = dns_message.build_query("site.example", 0x1234, dns_message.TYPE_A)
FAILED = (dns_message.TRANSPORT_FAIL, None)


def packet(*records, flags=0x8180, authority=(), counts=None, query=QUERY):
    answers, others = counts or (len(records), len(authority))
    return (query[:2] + struct.pack("!5H", flags, 1, answers, others, 0) + query[12:]
            + b"".join(records) + b"".join(authority))


def parse(data, collect=True, want=dns_message.TYPE_A, question=QUERY[12:]):
    return dns_message.parse_response(data, 0x1234, want, question, collect)


@pytest.mark.parametrize("whole", [
    packet(address_record("192.0.2.1"), address_record("192.0.2.2")),
    packet(record(5, 60, b"\x01b\xc0\x0c"), address_record("192.0.2.1", owner=b"\x01b\xc0\x0c"))])
def test_a_reply_that_stops_early_is_no_answer(whole):
    assert parse(whole)[0] == dns_message.OK
    for length in range(len(whole)):
        assert parse(whole[:length]) == FAILED, length


def test_a_missing_authority_section_means_the_usual_time():
    whole = packet(authority=[soa(200)])
    assert parse(whole) == (dns_message.NODATA, 200)
    start = len(QUERY)
    for length in range(start, len(whole)):
        assert parse(whole[:length]) == (dns_message.NODATA, 30), length


@pytest.mark.parametrize("flags", [
    0x0180,                         # a question, not a reply
    0x8980, 0x9180,                 # an answer to something other than a lookup
    0x8181, 0x8184, 0x8185, 0x818f,  # refused, or no idea what was asked
    0x8380,                         # cut short, and nothing useful before that
])
def test_replies_that_say_nothing(flags):
    assert parse(packet(flags=flags)) == FAILED


def test_other_replies_to_the_same_question():
    assert parse(packet(flags=0x8182)) == (dns_message.SERVFAIL, None)
    assert parse(packet(flags=0x8182), question=None) == FAILED         # nobody checked it
    assert parse(packet(flags=0x8183)) == (dns_message.NXDOMAIN, 30)
    assert parse(packet(address_record("192.0.2.1"), flags=0x8183))[0] == dns_message.NXDOMAIN
    # Cut short, but what arrived can be used.
    assert parse(packet(address_record("192.0.2.1"), flags=0x8380)) == (
        dns_message.OK, (("192.0.2.1",), 300))


def test_a_reply_to_another_question():
    other = dns_message.build_query("site.examplf", 0x1234, dns_message.TYPE_A)
    for flags in (0x8180, 0x8182, 0x8183):
        assert parse(packet(address_record("192.0.2.1"), query=other, flags=flags)) == FAILED
    good = packet(address_record("192.0.2.1"))
    assert dns_message.parse_response(good, 0x1235, dns_message.TYPE_A) == FAILED     # wrong number
    two = good[:4] + b"\0\2" + good[6:]
    assert parse(two) == FAILED                                                 # two questions
    chaos = good[:len(QUERY) - 2] + b"\0\3" + good[len(QUERY):]
    assert parse(chaos, question=None) == FAILED                                # another class


@pytest.mark.parametrize("useless", [
    address_record("192.0.2.9", rclass=3), record(1, 300, b"\1\2\3"), record(1, 300, b"\1" * 16),
    address_record("2001:db8::1"), record(16, 300, b"\4text")])
def test_records_that_are_not_addresses_of_the_kind_asked_for(useless):
    assert parse(packet(useless)) == (dns_message.NODATA, 30)
    assert parse(packet(useless, address_record("192.0.2.1"))) == (
        dns_message.OK, (("192.0.2.1",), 300))


def test_all_addresses_of_one_name():
    first = [address_record("192.0.2.1", 300), address_record("192.0.2.2", 60)]
    more = [address_record("192.0.2.1", 5), address_record("192.0.2.3", 900),
            address_record("192.0.2.4", 1, owner=b"\x01x\xc0\x0c")]     # another name
    whole = packet(*first, *more)
    assert parse(whole) == (dns_message.OK, (("192.0.2.1", "192.0.2.2", "192.0.2.3"), 60))
    assert parse(whole, collect=False) == (dns_message.OK, ("192.0.2.1", 300))
    many = packet(*(address_record(f"192.0.2.{n}") for n in range(1, 31)))
    assert len(parse(many)[1][0]) == 16


@pytest.mark.parametrize("authority, seconds", [
    ([soa(200)], 200), ([soa(200, ttl=40)], 40), ([soa(3)], 15), ([soa(99999, ttl=99999)], 600),
    ([record(2, 50, b"\0"), soa(77)], 77), ([record(2, 50, b"\0")], 30),
    ([record(6, 50, b"\0" * 21)], 30), ([record(6, 50, b"\0" * 22)], 15), ([], 30)])
def test_how_long_a_negative_answer_may_be_kept(authority, seconds):
    assert parse(packet(authority=authority)) == (dns_message.NODATA, seconds)
    assert parse(packet(authority=authority, flags=0x8183)) == (dns_message.NXDOMAIN, seconds)


def test_a_count_without_records_is_harmless():
    assert parse(packet(counts=(1, 0))) == FAILED
    assert parse(packet(counts=(0, 3))) == (dns_message.NODATA, 30)


def test_a_name_in_a_question():
    assert dns_message.build_query("a.b.", 1, 28)[12:] == b"\1a\1b\0\0\x1c\0\1"
    assert dns_message.build_query("a" * 63, 1)[12:14] == b"\x3fa"
    with pytest.raises(ValueError, match="too long"):
        dns_message.build_query("a" * 64, 1)


def test_the_test_packets_are_what_servers_send():
    """`reply` is used by every test in test_dns_chain.py."""
    assert parse(reply(QUERY, found("192.0.2.1", ttl=9))) == (dns_message.OK, (("192.0.2.1",), 9))
    assert parse(reply(QUERY, negative("nxdomain", 99))) == (dns_message.NXDOMAIN, 99)

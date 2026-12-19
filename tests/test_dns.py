"""Behavioral-equivalence tests for helloshard.dns.

The exact same input battery recorded in tests/_golden.json (generated from
the original CLI core before the refactor) is re-run against the migrated
helloshard.dns functions. Any mismatch means logic drifted during the move.
"""
from __future__ import annotations

import io
import json
import os

import helloshard.dns as dns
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
        got = dns._build_dns_query(case["host"], case["tid"], case["qtype"])
        assert got.hex() == case["hex"], case


def test_parse_dns_response():
    for case in _GOLDEN["parse_dns_response"]:
        buf = bytes.fromhex(case["buf_hex"])
        got = dns._parse_dns_response(buf, case["tid"], case["want_type"])
        assert got == _expected(case), case


def test_parse_dns_rejects_query_form_and_mismatched_question():
    case = next(c for c in _GOLDEN["parse_dns_response"] if c.get("name") == "valid_A")
    packet = bytearray.fromhex(case["buf_hex"])
    packet[2] &= 0x7f  # clear QR: this is a query, not a response
    assert dns._parse_dns_response(bytes(packet), case["tid"], case["want_type"])[0] == dns._DNS_TRANSPORT_FAIL

    packet = bytearray.fromhex(case["buf_hex"])
    qtype_offset = dns._skip_name(packet, 12)
    packet[qtype_offset:qtype_offset + 2] = (dns._DNS_TYPE_AAAA).to_bytes(2, "big")
    assert dns._parse_dns_response(bytes(packet), case["tid"], case["want_type"])[0] == dns._DNS_TRANSPORT_FAIL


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

    monkeypatch.setattr(dns.socket, "socket", FakeDatagramSocket)
    monkeypatch.setattr(dns.secrets, "randbits", lambda _bits: 0x1234)
    outcome, data = dns._udp_dns_query("example.com", "8.8.8.8")
    assert peer["address"] == ("8.8.8.8", 53)
    assert outcome == dns._DNS_OK
    assert data[0] == "1.2.3.4"


def test_negative_ttl():
    for case in _GOLDEN["negative_ttl"]:
        buf = bytes.fromhex(case["buf_hex"])
        got = dns._negative_ttl(buf, case["off"], case["nscount"])
        assert got == case["result"], case


def test_skip_name():
    for case in _GOLDEN["skip_name"]:
        buf = bytes.fromhex(case["buf_hex"])
        got = dns._skip_name(buf, case["off"])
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
    question = reply[12:dns._skip_name(reply, 12) + 4]
    assert dns._parse_dns_response(reply, case["tid"], 1, question.upper())[0] == dns._DNS_OK
    wrong = dns._build_dns_query("different.test", case["tid"])[12:]
    assert dns._parse_dns_response(reply, case["tid"], 1, wrong)[0] == dns._DNS_TRANSPORT_FAIL

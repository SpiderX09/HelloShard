"""Problems found by the December 2026 audit, each reproduced first."""
import base64
import os
import queue
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

from helloshard import config, diagnostics, dns, proxy, server, shaping
from helloshard.logformat import friendly_format

SITE = "www.a-blocked-site.test"
SRC = str(Path(__file__).resolve().parents[1] / "src")


def client_hello(site=SITE):
    tls = ssl.create_default_context().wrap_bio(
        ssl.MemoryBIO(), out := ssl.MemoryBIO(), server_hostname=site)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return out.read()


# ── Small pieces ─────────────────────────────────────────────────────────────
class Recorder:
    def __init__(self):
        self.writes = []

    def sendall(self, data):
        self.writes.append(bytes(data))


@pytest.mark.parametrize("frag", [1, 2, 7, 13, 40, 100, 512])
def test_small_pieces_cut_the_name_whatever_the_kernel_joins(frag):
    hello, name = client_hello(), SITE.encode()
    sock = Recorder()
    shaping.send_hello(sock, hello, shaping.PIECES, frag)
    assert b"".join(sock.writes) == hello
    first = shaping._FIRST_FLIGHT
    # The first flight stays as it was: some filters give up after it.
    if frag < len(name):
        assert sock.writes[:first] == shaping._pieces(hello, frag)[:first]
    assert not any(name in write for write in sock.writes)
    # Everything after any one packet could be joined into the next.
    assert name not in b"".join(sock.writes[first + 1:])


def test_a_hello_without_a_name_is_sent_in_few_writes():
    record = b"\x16\x03\x01\x02\x00\x01" + bytes(511)
    sock = Recorder()
    shaping.send_hello(sock, record, shaping.PIECES, 1)
    assert b"".join(sock.writes) == record
    assert len(sock.writes) == shaping._FIRST_FLIGHT + 1


_ON_THE_WIRE = """
import socket, sys, time
sys.path.insert(0, sys.argv[1])
from helloshard import shaping
hello, name = bytes.fromhex(sys.argv[2]), sys.argv[3].encode()
raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
raw.bind(("lo", 0))
with socket.create_server(("127.0.0.1", 0)) as server:
    port = server.getsockname()[1]
    with socket.create_connection(("127.0.0.1", port)) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        shaping.send_hello(sock, hello, int(sys.argv[4]), 2)
        with server.accept()[0] as peer:
            got = b""
            while len(got) < len(hello):
                got += peer.recv(65536)
raw.settimeout(0.2)
packets = []
try:
    while True:
        packet = raw.recv(70000)[14:]
        tcp = packet[(packet[0] & 15) * 4:int.from_bytes(packet[2:4], "big")]
        if int.from_bytes(tcp[2:4], "big") == port:
            packets.append(tcp[(tcp[12] >> 4) * 4:])
except TimeoutError:
    pass
print(sum(name in packet for packet in packets), len([p for p in packets if p]))
"""


@pytest.mark.parametrize("method", [shaping.PIECES, shaping.SPLIT_NAME,
                                    shaping.RECORDS, shaping.RECORDS_PIECES])
def test_no_packet_carries_the_whole_name_on_a_slow_link(method):
    """Loopback acknowledges at once, which hid this: only with a delay does the
    kernel join what it may not send yet."""
    if not all(map(shutil.which, ("unshare", "ip", "tc"))) or subprocess.run(
            ["unshare", "-Urn", "tc", "qdisc", "add", "dev", "lo", "root", "netem",
             "delay", "1ms"], capture_output=True).returncode:
        problem = "needs unprivileged network namespaces and netem"
        # CI has one job that provides them, where a skip would hide a gap.
        if os.environ.get("HELLOSHARD_NEED_NETNS"):
            pytest.fail(problem)
        pytest.skip(problem)
    done = subprocess.run(
        ["unshare", "-Urn", "sh", "-c", "ip link set lo up && tc qdisc add dev lo root "
         'netem delay 20ms && exec "$0" "$@"', sys.executable, "-c", _ON_THE_WIRE, SRC,
         client_hello().hex(), SITE, str(method)], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    whole, packets = map(int, done.stdout.split())
    assert whole == 0 and packets > 1


# ── DNS answers ──────────────────────────────────────────────────────────────
@pytest.fixture
def resolvers(monkeypatch):
    """Answers per resolver address: an rcode, a list of IPv4 addresses, or an
    exception. Returns (answers, hosts asked)."""
    dns.clear_caches()
    answers, asked = {}, []

    def reply(host, path, **_kwargs):
        asked.append(host)
        answer = answers.get(host, answers.get("*"))
        if isinstance(answer, Exception):
            raise answer
        query = base64.urlsafe_b64decode(path.split("dns=")[-1] + "===")
        ips = answer if isinstance(answer, list) else []
        rcode = answer if isinstance(answer, int) else 0
        packet = struct.pack("!6H", 0, 0x8180 | rcode, 1, len(ips), 0, 0) + query[12:]
        for ip in ips:
            packet += b"\xc0\x0c" + query[-4:] + struct.pack("!IH", 60, 4) + socket.inet_aton(ip)
        return 200, packet

    monkeypatch.setattr(dns, "_fragmented_https_get", reply)
    monkeypatch.setattr(dns, "_hosts_names", dict)
    monkeypatch.setattr(dns, "_skip_unroutable", lambda ip: ":" in ip)
    yield answers, asked
    dns.clear_caches()


@pytest.mark.parametrize("url", [None, "https://resolver.test/q"])
@pytest.mark.parametrize("fallback", [False, True])
def test_a_site_with_broken_dns_is_not_a_blocked_resolver(resolvers, monkeypatch, url, fallback):
    answers, asked = resolvers
    answers["*"] = 2
    monkeypatch.setattr(dns, "_resolve_via_public_udp",
                        lambda *a, **k: pytest.fail("ordinary DNS overrode secure DNS"))
    for _ in range(4):
        with pytest.raises(socket.gaierror, match="SERVFAIL"):
            dns.connection_targets("broken.test", True, queue.Queue(), url, fallback)
    assert len(asked) == (1 if url else 2)      # and remembered for a moment
    assert dns.secure_dns_failures() == 0
    assert not any(map(dns._doh_demoted, config.DOH_SERVERS))


def test_a_second_resolver_may_know_better(resolvers):
    answers, _asked = resolvers
    answers.update({"1.1.1.1": 2, "*": ["192.0.2.7"]})
    assert dns.resolve_doh("picky.test", True, queue.Queue()) == "192.0.2.7"


def test_only_one_lookup_tests_a_blocked_resolver_again(resolvers, monkeypatch):
    answers, asked = resolvers
    now = [1000.0]
    monkeypatch.setattr(dns.time, "monotonic", lambda: now[0])
    answers.update({"1.1.1.1": TimeoutError(), "*": ["192.0.2.7"]})

    def lookups(count):
        asked.clear()
        for number in range(count):
            dns._doh_lookup(f"site{number}.test", "A", 1, queue.Queue())
        return asked.count("1.1.1.1")

    assert lookups(5) == 1
    for spell in (120, 240, 480, 960, 960):
        now[0] += spell - 1
        assert lookups(5) == 0
        now[0] += 2
        assert dns._doh_demoted("https://1.1.1.1/dns-query") is False   # one is trying
        assert lookups(5) == 0
        dns._doh_mark("https://1.1.1.1/dns-query", False)
    now[0] += 961
    answers["1.1.1.1"] = ["192.0.2.7"]
    assert lookups(5) == 5


@pytest.mark.parametrize("secure", [True, False])
def test_a_name_blocked_by_dns_never_reaches_this_computer(resolvers, monkeypatch, secure):
    answers, _asked = resolvers
    answers["*"] = ["0.0.0.0"]
    if not secure:
        monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("0.0.0.0", 0))])
    log = queue.Queue()
    with socket.create_server(("127.0.0.1", 0)) as local:
        ours, theirs = socket.socketpair()
        with ours, theirs:
            proxy.handle_connect(theirs, "ads.test", local.getsockname()[1], secure, 1, log)
            assert ours.recv(100).startswith(b"HTTP/1.1 502 ")
        local.settimeout(0.1)
        with pytest.raises(TimeoutError):
            local.accept()
    events = [log.get() for _ in range(log.qsize())]
    level, message = next(e for e in events if e[1].startswith("Could not connect"))
    assert friendly_format(level, message) == ("INFO", "ads.test — blocked by your DNS service")
    assert not any(e[0] in ("WARNING", "ERROR") for e in events)


def test_broken_site_dns_is_explained():
    message = ("Could not connect to broken.test:443 -> [Errno -2] the DNS records "
               "of broken.test cannot be read (SERVFAIL)")
    assert friendly_format("ERROR", message) == (
        "WARNING", "broken.test — the site’s DNS records are broken")
    assert diagnostics.classify(message) == "site DNS broken"


# ── Connections through a network that is gone ───────────────────────────────
def test_sent_data_cannot_wait_a_quarter_of_an_hour():
    with socket.socket() as sock:
        proxy._enable_keepalive(sock)
        assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT) == 120_000


def test_only_connections_from_a_lost_address_end(monkeypatch):
    lost = set()
    real = dns._is_local_address
    monkeypatch.setattr(dns, "_is_local_address",
                        lambda family, ip: ip not in lost and real(family, ip))
    monkeypatch.setattr(dns, "_family_usable", lambda _family: route)
    app = server.ProxyServer()
    with socket.create_server(("127.0.0.1", 0)) as site:
        pairs = []
        for source in ("127.0.0.3", "127.0.0.4"):
            sock = socket.create_connection(site.getsockname(), source_address=(source, 0))
            app._conns.add(sock)
            pairs.append((sock, site.accept()[0]))
        (old, old_peer), (kept, kept_peer) = pairs
        with old, old_peer, kept, kept_peer:
            lost.add("127.0.0.3")
            route = False           # a short outage: the address may come back
            app.network_changed()
            old.sendall(b"x")
            assert old_peer.recv(9) == b"x"
            route = True
            app.network_changed()
            old_peer.settimeout(2)
            assert old_peer.recv(9) == b""
            kept.sendall(b"y")
            assert kept_peer.recv(9) == b"y"
    assert "ended connections" in app.log_q.drain(9)[1][-1][0][1]


def test_a_foreign_address_is_not_ours():
    assert dns._is_local_address(socket.AF_INET, "127.0.0.1")
    assert not dns._is_local_address(socket.AF_INET, "192.0.2.55")

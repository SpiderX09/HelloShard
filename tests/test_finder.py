"""Splitting methods and Find What Works, against simulated filters."""
from __future__ import annotations

import shutil
import socket
import ssl
import struct
import subprocess
import queue
import threading
import time

import pytest

from helloshard import finder, learned, proxy, shaping

SITE = "blocked.test"


def _client_hello(site=SITE):
    tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out := ssl.MemoryBIO(),
                                                server_hostname=site)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    data = out.read()
    return data[:5 + int.from_bytes(data[3:5], "big")]


def _records(stream):
    """Split a byte stream into TLS records."""
    out = []
    while stream:
        size = 5 + int.from_bytes(stream[3:5], "big")
        out.append(stream[:size])
        stream = stream[size:]
    return out


# ── Methods ──────────────────────────────────────────────────────────────────

def test_site_name_is_found():
    hello = _client_hello("a-rather-long-name.example.org")
    start, end = shaping.find_sni(hello)
    assert hello[start:end] == b"a-rather-long-name.example.org"
    for broken in (b"", b"\x17\x03\x01\x00\x05hello", hello[:60], b"\x16" * 80):
        assert shaping.find_sni(broken) is None


@pytest.mark.parametrize("method", range(len(shaping.METHODS)))
def test_every_method_keeps_the_handshake_intact(method):
    hello = _client_hello()
    pieces = shaping.plan(hello, method, 2)
    assert len(pieces) > 1
    joined = b"".join(pieces)
    if method in (shaping.PIECES, shaping.SPLIT_NAME, shaping.AUTO):
        assert joined == hello
        return
    records = _records(joined)
    assert len(records) == 2
    assert all(r[:3] == hello[:3] for r in records)
    assert b"".join(r[5:] for r in records) == hello[5:]
    assert not any(SITE.encode() in r for r in records)


def test_split_name_cuts_through_the_name():
    pieces = shaping.plan(_client_hello(), shaping.SPLIT_NAME, 2)
    assert len(pieces) == 3
    assert not any(SITE.encode() in p for p in pieces)


def test_without_a_name_every_method_falls_back_to_pieces():
    record = b"\x16\x03\x01\x00\x06" + b"\x01" + b"\x00" * 5
    for method in range(len(shaping.METHODS)):
        assert shaping.plan(record, method, 3) == shaping._pieces(record, 3)


# ── A real TLS site behind simulated filters ─────────────────────────────────

@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl")
    folder = tmp_path_factory.mktemp("cert")
    for name in (SITE, "elsewhere.test"):
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
             "-keyout", str(folder / f"{name}.key"), "-out", str(folder / f"{name}.pem")],
            check=True, capture_output=True)
    return folder


def _site(certificate, name=SITE, port=0, status=200, asks_again=False):
    """A tiny HTTPS site. Returns its port. If it `asks_again`, clients have to
    send a second ClientHello, as it does not take the key they offer first."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate / f"{name}.pem", certificate / f"{name}.key")
    if asks_again:
        context.set_ecdh_curve("secp384r1")
    listener = socket.create_server(("127.0.0.1", port))

    def serve(raw):
        try:
            with context.wrap_socket(raw, server_side=True) as conn:
                conn.recv(4096)
                conn.sendall(f"HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n".encode())
        except OSError:
            pass

    def loop():
        while True:
            raw, _ = listener.accept()
            threading.Thread(target=serve, args=(raw,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1]


def _filter(upstream, joins_records, address="127.0.0.1", port=0, silent=False):
    """A filter in front of `upstream` that resets any connection whose
    ClientHello shows the blocked name: in a single TLS record, or, when
    `joins_records`, anywhere in the handshake; when `silent`, it drops the
    connection without a word instead. A later ClientHello that shows the name
    in one record is reset too. Returns its port."""
    listener = socket.create_server((address, port))

    def reset(sock):
        if silent:
            held.append(sock)
            return
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()

    def pump(src, dst, watch=False):
        seen = b""
        try:
            while data := src.recv(65536):
                seen = (seen + data)[-4096:] if watch else b""
                if SITE.encode() in seen:
                    return reset(src)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (src, dst):
                try: sock.shutdown(socket.SHUT_RDWR)
                except OSError: pass

    def inspect(client):
        stream, handshake = b"", b""
        while len(handshake) < 4 or len(handshake) < 4 + int.from_bytes(handshake[1:4], "big"):
            data = client.recv(65536)
            if not data:
                return client.close()
            stream += data
            records = []
            while len(stream) >= 5 and len(stream) >= 5 + int.from_bytes(stream[3:5], "big"):
                size = 5 + int.from_bytes(stream[3:5], "big")
                records.append(stream[:size])
                stream = stream[size:]
            for record in records:
                handshake += record[5:]
                if SITE.encode() in (handshake if joins_records else record):
                    return reset(client)
            # hold back what has been read, to forward once it is approved
            client_bytes.setdefault(client, b"")
            client_bytes[client] += b"".join(records)
        server = socket.create_connection(("127.0.0.1", upstream))
        server.sendall(client_bytes.pop(client) + stream)
        threading.Thread(target=pump, args=(server, client), daemon=True).start()
        pump(client, server, watch=True)

    client_bytes = {}
    held = []

    def loop():
        while True:
            client, _ = listener.accept()
            threading.Thread(target=inspect, args=(client,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1]


def _search(certificate, port):
    context = finder._context()
    context.load_verify_locations(certificate / f"{SITE}.pem")
    return finder.find(SITE, port=port, context=context,
                       resolve=lambda *a, **k: "127.0.0.1",
                       ordinary=lambda site: "127.0.0.1")


def test_a_record_filter_is_beaten_by_splitting_records(certificate):
    results = _search(certificate, _filter(_site(certificate), joins_records=False))
    by_method = {(a.method, a.frag): a for a in results}
    assert not by_method[(finder.DIRECT, 0)].ok
    assert by_method[(finder.DIRECT, 0)].problem == finder.RESET
    assert by_method[(shaping.RECORDS, 2)].ok
    assert by_method[(shaping.RECORDS_PIECES, 2)].ok
    assert not by_method[(shaping.PIECES, 2)].ok
    kind, best = finder.verdict(results)
    assert kind == "found" and best.method == shaping.RECORDS


def test_a_filter_that_joins_records_is_reported_honestly(certificate):
    results = _search(certificate, _filter(_site(certificate), joins_records=True))
    assert not any(a.ok for a in results)
    assert finder.verdict(results) == ("no-luck", None)


def test_connections_to_one_site_are_spaced_out(certificate, monkeypatch):
    """Some filters freeze a site that is opened many times at once. Redirects
    are followed on connections of their own, which count too."""
    monkeypatch.setattr(finder, "SPACING", 0.2)
    starts = []
    real = finder.attempt

    def attempt(*args, **kwargs):
        starts.append(time.monotonic())
        result = real(*args, **kwargs)
        return finder.replace(result, location="" if kwargs.get("path") else "/en/")

    monkeypatch.setattr(finder, "attempt", attempt)
    results = _search(certificate, _site(certificate))
    assert all(a.ok for a in results) and len(starts) == 2 * len(results)
    starts.sort()
    assert min(b - a for a, b in zip(starts, starts[1:])) > 0.19


def test_an_open_site_needs_no_help(certificate):
    assert finder.verdict(_search(certificate, _site(certificate)))[0] == "direct"


def test_a_site_answered_by_someone_else_is_intercepted(certificate):
    results = _search(certificate, _site(certificate, "elsewhere.test"))
    assert {a.problem for a in results} == {finder.INTERCEPTED}
    assert finder.verdict(results) == ("intercepted", None)


def test_a_refused_connection_is_unreachable():
    closed = socket.create_server(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    results = finder.find(SITE, port=port, resolve=lambda *a, **k: "127.0.0.1",
                          ordinary=lambda site: "127.0.0.1")
    assert all(row.problem == "refused" for row in results)
    assert finder.verdict(results) == ("unreachable", None)


def test_a_site_blocked_only_at_the_networks_address_needs_no_splitting(certificate):
    """The network's DNS gives an address behind a filter; secure DNS gives
    another, unfiltered one. Without HelloShard it is blocked, yet no
    splitting is needed: secure DNS alone gets through."""
    port = _site(certificate)
    _filter(port, joins_records=True, address="127.0.0.2", port=port)
    context = finder._context()
    context.load_verify_locations(certificate / f"{SITE}.pem")
    results = finder.find(SITE, port=port, context=context,
                          resolve=lambda *a, **k: "127.0.0.1",
                          ordinary=lambda site: "127.0.0.2")
    assert results[0].method == finder.ORDINARY and not results[0].ok
    assert finder.verdict(results)[0] == "configured"


def test_a_site_the_networks_dns_will_not_find_needs_no_splitting(certificate):
    def no_answer(site):
        raise socket.gaierror("not found")
    context = finder._context()
    context.load_verify_locations(certificate / f"{SITE}.pem")
    results = finder.find(SITE, port=_site(certificate), context=context,
                          resolve=lambda *a, **k: "127.0.0.1", ordinary=no_answer)
    assert results[0].problem == finder.DNS
    assert results[0].stage == "dns" and results[0].status == 0
    assert finder.verdict(results)[0] == "configured"


def test_without_secure_dns_the_route_without_helloshard_is_not_tried_twice():
    assert finder.candidates(False) == finder.CANDIDATES
    assert finder.candidates(True)[0] == (finder.ORDINARY, 0)
    assert finder.label(finder.DIRECT, 0) == "Secure DNS only"
    assert finder.label(finder.DIRECT, 0, use_doh=False) == "Without HelloShard"
    assert finder.label(finder.ORDINARY, 0) == "Without HelloShard"


def test_the_proxy_uses_the_chosen_method(certificate):
    """Through HelloShard itself, set to split records, past the record filter."""
    gate = _filter(_site(certificate), joins_records=False)
    for method, should_pass in ((shaping.PIECES, False), (shaping.RECORDS, True)):
        listener = socket.create_server(("127.0.0.1", 0))

        def serve(m=method):
            client, _ = listener.accept()
            proxy.handle_client(client, False, 2, queue.Queue(), shape=m)

        threading.Thread(target=serve, daemon=True).start()
        raw = socket.create_connection(listener.getsockname())
        raw.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % gate)
        reply = b""
        while not reply.endswith(b"\r\n\r\n"):
            reply += raw.recv(1)
        context = ssl.create_default_context(cafile=str(certificate / f"{SITE}.pem"))
        raw.settimeout(5)
        try:
            with context.wrap_socket(raw, server_hostname=SITE) as tls:
                tls.sendall(b"GET / HTTP/1.1\r\n\r\n")
                passed = tls.recv(20).startswith(b"HTTP/1.1 200")
        except (OSError, ssl.SSLError):
            passed = False
        assert passed is should_pass, shaping.METHODS[method][0]


def _through_proxy(certificate, port, memory, log=None, shape=shaping.AUTO):
    """One HTTPS request through HelloShard, set to Automatic unless `shape`
    says otherwise. True if it worked."""
    listener = socket.create_server(("127.0.0.1", 0))
    log = log if log is not None else queue.Queue()

    def serve():
        client, _ = listener.accept()
        proxy.handle_client(client, False, 2, log, shape=shape, memory=memory)

    threading.Thread(target=serve, daemon=True).start()
    raw = socket.create_connection(listener.getsockname())
    raw.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % port)
    reply = b""
    while not reply.endswith(b"\r\n\r\n"):
        reply += raw.recv(1)
    context = ssl.create_default_context(cafile=str(certificate / f"{SITE}.pem"))
    raw.settimeout(15)
    try:
        with context.wrap_socket(raw, server_hostname=SITE) as tls:
            tls.sendall(b"GET / HTTP/1.1\r\n\r\n")
            return tls.recv(20).startswith(b"HTTP/1.1 200")
    except (OSError, ssl.SSLError):
        return False
    finally:
        listener.close()


def _messages(log):
    found = []
    while not log.empty():
        found.append(log.get_nowait())
    return found


def test_automatic_finds_and_remembers_the_way_past_a_record_filter(certificate, tmp_path):
    memory = learned.Learned(tmp_path / "learned.json")
    gate = _filter(_site(certificate), joins_records=False)
    log = queue.Queue()
    assert _through_proxy(certificate, gate, memory, log)
    lines = _messages(log)
    assert ("WARNING", "127.0.0.1: Name split failed, trying Record split") in lines
    assert ("INFO", "127.0.0.1: Record split gets through, remembered for this site") in lines
    assert memory.get("127.0.0.1") == (shaping.RECORDS, 0)
    # The next connection goes the remembered way straight away.
    assert _through_proxy(certificate, gate, memory, log)
    assert not [m for m in _messages(log) if m[0] == "WARNING"]
    # Kept across restarts.
    assert learned.Learned(tmp_path / "learned.json").get("127.0.0.1") == (shaping.RECORDS, 0)


def test_a_site_that_asks_for_a_second_client_hello_gets_past_a_filter(certificate, tmp_path):
    """Its name would otherwise go out whole in the second one."""
    gate = _filter(_site(certificate, asks_again=True), joins_records=False)
    by_method = {(a.method, a.frag): a.ok for a in _search(certificate, gate)}
    assert by_method[shaping.RECORDS, 2] and by_method[shaping.RECORDS_PIECES, 2]
    assert not by_method[finder.DIRECT, 0]

    memory = learned.Learned(tmp_path / "learned.json")
    log = queue.Queue()
    assert _through_proxy(certificate, gate, memory, log)
    assert memory.get("127.0.0.1") == (shaping.RECORDS, 0)
    assert not any("no secure" in m[1] for m in _messages(log))
    assert _through_proxy(certificate, gate, memory, log, shape=shaping.RECORDS)


def test_a_second_client_hello_does_not_show_that_a_method_works(certificate, tmp_path):
    """The site answers it before the browser has seen any certificate."""
    memory = learned.Learned(tmp_path / "learned.json")
    worked, rejected = [], []
    memory.worked = lambda *what: worked.append(what)
    memory.rejected = lambda *what: rejected.append(what) or True
    site = _site(certificate, "elsewhere.test", asks_again=True)
    assert not _through_proxy(certificate, site, memory)
    time.sleep(0.2)
    assert not worked and len(rejected) == 1


@pytest.mark.parametrize("size", [1, 3, 7, 100, 65536])
@pytest.mark.parametrize("answer", ["again", "again after a marker", "key exchange", "text"])
def test_the_clients_answer_arrives_whole_however_it_is_cut_up(answer, size):
    marker, hello = b"\x14\x03\x03\x00\x01\x01", _client_hello()
    finished = b"\x17\x03\x03\x00\x35" + b"f" * 53
    data = {"again": hello + finished, "again after a marker": marker + hello + finished,
            "key exchange": b"\x16\x03\x03\x00\x05\x10abcd" + marker + finished,
            "text": b"EHLO example.org\r\n"}[answer]
    browser, client = socket.socketpair()
    remote, site = socket.socketpair()
    again = []

    def resend(record):
        again.append(record)
        remote.sendall(record)

    relay = threading.Thread(target=proxy.relay, args=(client, remote),
                             kwargs={"resend": resend}, daemon=True)
    with browser, client, remote, site:
        relay.start()
        # The marker is a write of its own, or shares one with what follows.
        pieces = [data[i:i + size] for i in range(0, len(data), size)]
        if data.startswith(marker) and size < len(marker):
            pieces = [marker] + [data[i:i + size] for i in range(len(marker), len(data), size)]
        for piece in pieces:
            browser.sendall(piece)
            time.sleep(0.0005)
        browser.shutdown(socket.SHUT_WR)
        site.settimeout(5)
        got = b""
        while chunk := site.recv(65536):
            got += chunk
        site.close()
        relay.join(5)
    assert got == data and not relay.is_alive()
    assert again == ([hello] if answer.startswith("again") else [])


def test_automatic_does_not_trust_a_reply_the_browser_rejects(certificate, tmp_path):
    """A block page can answer the handshake too, but not with the site's
    certificate."""
    memory = learned.Learned(tmp_path / "learned.json")
    gate = _filter(_site(certificate, "elsewhere.test"), joins_records=False)
    log = queue.Queue()
    assert not _through_proxy(certificate, gate, memory, log)
    time.sleep(0.2)
    assert len(memory) == 0 and not any("remembered" in m[1] for m in _messages(log))


def test_automatic_gets_past_a_filter_that_stays_silent(certificate, tmp_path, monkeypatch):
    monkeypatch.setattr(proxy, "REPLY_LIMIT", 2.0)
    memory = learned.Learned(tmp_path / "learned.json")
    log = queue.Queue()
    assert _through_proxy(certificate, _filter(_site(certificate), joins_records=False,
                                               silent=True), memory, log)
    assert ("WARNING", "127.0.0.1: Name split got no answer, trying Record split") in _messages(log)
    assert memory.get("127.0.0.1") == (shaping.RECORDS, 0)


def test_automatic_leaves_an_open_site_alone(certificate, tmp_path):
    memory = learned.Learned(tmp_path / "learned.json")
    log = queue.Queue()
    assert _through_proxy(certificate, _site(certificate), memory, log)
    assert not [m for m in _messages(log) if m[0] in ("WARNING", "ERROR")]
    assert len(memory) == 0 and not (tmp_path / "learned.json").exists()


def test_automatic_says_so_when_nothing_gets_through(certificate, tmp_path, monkeypatch):
    monkeypatch.setattr(proxy, "REPLY_LIMIT", 2.0)
    memory = learned.Learned(tmp_path / "learned.json")
    log = queue.Queue()
    assert not _through_proxy(certificate, _filter(_site(certificate), joins_records=True),
                              memory, log)
    lines = _messages(log)
    assert ("ERROR", "No method gets through to 127.0.0.1") in lines
    assert sum(m[0] == "WARNING" for m in lines) == len(learned.ORDER) - 1
    assert len(memory) == 0


@pytest.mark.parametrize("slow, problem", [(False, "connection refused"),
                                           (True, "time ran out before every method")])
def test_a_site_not_tried_every_way_says_nothing_about_methods(
        certificate, tmp_path, monkeypatch, slow, problem):
    """The first method fails, and the others do not get their turn."""
    monkeypatch.setattr(proxy, "REPLY_LIMIT", 1.0)
    port, opened = _filter(_site(certificate), joins_records=True), []
    connect_remote = proxy.connect_remote

    def connect(*args, **kwargs):
        opened.append(1)
        if len(opened) > 1:
            if not slow:
                raise ConnectionRefusedError("refused")
            threading.Event().wait(1.2)
        return connect_remote(*args, **kwargs)

    monkeypatch.setattr(proxy, "connect_remote", connect)
    memory = learned.Learned(tmp_path / "learned.json")
    log = queue.Queue()
    assert not _through_proxy(certificate, port, memory, log)
    errors = [event.problem for event in _messages(log) if event[0] == "ERROR"]
    assert errors == [problem]
    assert not memory.failed_lately("127.0.0.1")


def test_a_late_answer_beats_a_failed_connection(certificate, tmp_path, monkeypatch):
    """The page opened, so the attempt beside it that was refused is no error."""
    monkeypatch.setattr(proxy, "REPLY_LIMIT", 4.0)
    connect_remote, opened, port = proxy.connect_remote, [], _site(certificate)
    send_hello = proxy.send_hello

    def connect(*args, **kwargs):
        opened.append(1)
        if len(opened) > 1:
            threading.Timer(0.3, late.set).start()
            raise ConnectionRefusedError("refused")
        return connect_remote(*args, **kwargs)

    late = threading.Event()

    def held_back(*args):
        threading.Thread(target=lambda: (late.wait(5), send_hello(*args)), daemon=True).start()

    monkeypatch.setattr(proxy, "connect_remote", connect)
    monkeypatch.setattr(proxy, "send_hello", held_back)
    log = queue.Queue()
    assert _through_proxy(certificate, port, learned.Learned(tmp_path / "learned.json"), log)
    assert len(opened) == 2 and not [m for m in _messages(log) if m[0] == "ERROR"]


def test_automatic_lets_the_server_speak_first(tmp_path):
    """SSH and mail servers greet first; Automatic must not wait for the client."""
    server = socket.create_server(("127.0.0.1", 0))

    def greet():
        conn, _ = server.accept()
        conn.sendall(b"SSH-2.0-test\r\n")
        conn.recv(100)
        conn.close()

    threading.Thread(target=greet, daemon=True).start()
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        client, _ = listener.accept()
        proxy.handle_client(client, False, 2, queue.Queue(), shape=shaping.AUTO,
                            memory=learned.Learned(tmp_path / "l.json"))

    threading.Thread(target=serve, daemon=True).start()
    raw = socket.create_connection(listener.getsockname())
    raw.settimeout(5)
    raw.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % server.getsockname()[1])
    data = b""
    while b"SSH-2.0" not in data:
        chunk = raw.recv(100)
        assert chunk
        data += chunk
    raw.close()


def test_sites_are_cleaned_up():
    assert finder.clean_site(" https://Example.ORG/page?q=1 ") == "example.org"
    assert finder.clean_site("user@example.org:443") == "example.org"
    for bad in ("", "nas", "1.2.3.4", "exa mple.org", "example.org:8443", "-a.org"):
        assert finder.clean_site(bad) is None


def test_piece_size_matters_only_where_it_is_used():
    assert shaping.key(shaping.RECORDS, 2) == shaping.key(shaping.RECORDS, 7)
    assert shaping.key(shaping.PIECES, 2) != shaping.key(shaping.PIECES, 1)


@pytest.mark.parametrize("status", [200, 301, 401, 403, 405, 429, 503])
def test_https_status_is_reported_without_following_redirects(certificate, status):
    results = _search(certificate, _site(certificate, status=status))
    assert all(a.status == status and a.ok == (status < 400) for a in results)
    kind, attempt = finder.verdict(results)
    assert kind == ("direct" if status < 400 else "http")
    assert attempt.status == status


def test_split_status_and_interim_response():
    parts = iter([b"HT", b"TP/1.1 103 Early Hints\r\nLink: </image>\r\n",
                  b"\r\nHTTP/1.1 4", b"29 Too Many Requests\r\n"])
    assert finder._http_status(lambda size: next(parts)) == 429


def test_incomplete_and_malformed_status_do_not_pass():
    for data in (b"HTTP/", b"HTTP/1.1 999 Bad\r\n", b"HTTP/1.1 2000\r\n", b"junk\r\n"):
        parts = iter([data, b""])
        assert finder._http_status(lambda size: next(parts)) == 0
    assert finder._http_status(lambda size: b"x" * size) == 0


def test_direct_denial_does_not_recommend_a_different_method():
    direct = finder.Attempt(finder.DIRECT, 0, False, 0.1, "http", 403)
    split = finder.Attempt(shaping.RECORDS, 2, True, 0.2, status=200)
    assert finder.verdict([direct, split]) == ("http", direct)


def test_only_ordinary_comparison_succeeds():
    outside = finder.Attempt(finder.ORDINARY, 0, True, 0.1, status=200)
    direct = finder.Attempt(finder.DIRECT, 0, False, 0.1, finder.TIMEOUT)
    assert finder.verdict([outside, direct]) == ("ordinary-only", outside)


def test_tls_setup_failure_is_reported(certificate):
    class FailedContext:
        def wrap_bio(self, *args, **kwargs):
            raise ssl.SSLError("TLS setup failed")

    result = finder.attempt(SITE, finder.DIRECT, 0, "127.0.0.1",
                            _site(certificate), FailedContext())
    assert not result.ok and result.problem == finder.TLS


@pytest.mark.parametrize("handshake, expected", [(False, "tls-timeout"), (True, "no-http")])
def test_timeout_reports_last_phase(certificate, handshake, expected):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(certificate / f"{SITE}.pem", certificate / f"{SITE}.key")
    client = finder._context()
    client.load_verify_locations(certificate / f"{SITE}.pem")
    release = threading.Event()
    received = []

    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(3)

        def stall():
            with listener.accept()[0] as raw:
                raw.settimeout(3)
                if handshake:
                    with server.wrap_socket(raw, server_side=True) as conn:
                        received.append(conn.recv(4096))
                        release.wait(3)
                else:
                    release.wait(3)

        thread = threading.Thread(target=stall, daemon=True)
        thread.start()
        try:
            row = finder.attempt(SITE, finder.DIRECT, 0, "127.0.0.1",
                                 listener.getsockname()[1], client, timeout=1)
        finally:
            release.set()
            thread.join(4)
    assert not thread.is_alive()
    if handshake:
        assert received[0].startswith(b"GET / HTTP/1.1\r\n")
        assert b"\r\nUser-Agent: " in received[0]
    assert row.problem == finder.TIMEOUT
    assert row.stage == ("http" if handshake else "tls")
    assert finder.verdict([row]) == (expected, None)


def test_rate_limit_on_one_method_prevents_learning_another():
    direct = finder.Attempt(finder.DIRECT, 0, False, 0.1, finder.RESET, stage="tls")
    success = finder.Attempt(shaping.SPLIT_NAME, 2, True, 0.2, status=200)
    limited = finder.Attempt(shaping.RECORDS, 2, False, 0.2, finder.HTTP, 429)
    assert finder.verdict([direct, success, limited]) == (finder.HTTP, limited)


def test_tcp_timeout_is_not_a_tls_failure():
    row = finder.Attempt(finder.DIRECT, 0, False, 8, finder.TIMEOUT, stage="tcp")
    assert finder.verdict([row]) == ("unreachable", None)


def test_late_failure_does_not_hide_certificate_rejection():
    invalid = finder.Attempt(finder.DIRECT, 0, False, 0.1, finder.INTERCEPTED, stage="tls")
    late = finder.Attempt(shaping.RECORDS, 2, False, 8, finder.TIMEOUT, stage="http")
    assert finder.verdict([invalid, late]) == ("intercepted", None)


def test_switch_during_automatic_keeps_transfer_without_learning(certificate, tmp_path, monkeypatch):
    memory = learned.Learned(tmp_path / "learned.json")
    gate = _filter(_site(certificate), joins_records=False)
    send = proxy.send_hello

    def switch(*args):
        memory.forget_failures()
        return send(*args)

    monkeypatch.setattr(proxy, "send_hello", switch)
    assert _through_proxy(certificate, gate, memory)
    assert len(memory) == 0


def test_site_test_stops_after_network_change(monkeypatch):
    current = [True]

    def resolve(*args, **kwargs):
        current[0] = False
        return "192.0.2.1"

    def unexpected(*args, **kwargs):
        pytest.fail("a stale test must not start more requests")

    monkeypatch.setattr(finder, "attempt", unexpected)
    with pytest.raises(finder.NetworkChanged):
        finder.find(SITE, resolve=resolve, ordinary=unexpected, current=lambda: current[0])

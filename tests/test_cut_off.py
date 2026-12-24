"""Networks that let a site answer, then cut the connection off."""
from __future__ import annotations

import fcntl
import queue
import socket
import ssl
import struct
import termios
import threading
import time

import pytest

from helloshard import finder, learned, proxy, shaping
from helloshard.records import Records
from test_finder import SITE, _messages, _site, certificate  # noqa: F401 (fixture)

PAGE = 200_000


def _server(handle):
    listener = socket.create_server(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1]


def _page_site(certificate, headers=None, body=bytes(PAGE), linger=False):
    """An HTTPS site whose home page is `body`."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate / f"{SITE}.pem", certificate / f"{SITE}.key")
    if headers is None:
        headers = f"Content-Length: {len(body)}"

    def handle(raw):
        try:
            with context.wrap_socket(raw, server_side=True) as conn:
                while request := conn.recv(4096):
                    head = headers(request) if callable(headers) else headers
                    conn.sendall(f"HTTP/1.1 200 OK\r\n{head}\r\n\r\n".encode() + body)
                    if not linger:
                        return
        except OSError:
            pass

    return _server(handle)


def _capped(upstream, cap=16_384, reset=False):
    """A filter that passes only `cap` bytes of each reply, then goes silent or
    resets, whatever the ClientHello looked like."""
    held = []

    def handle(client):
        server = socket.create_connection(("127.0.0.1", upstream))
        held.extend((client, server))

        def up():
            try:
                while data := client.recv(65536):
                    server.sendall(data)
            except OSError:
                pass

        threading.Thread(target=up, daemon=True).start()
        left = cap
        while left and (data := server.recv(min(left, 4096))):
            client.sendall(data)
            left -= len(data)
        if reset:
            # A reset throws away what is still on its way, so let it arrive.
            while struct.unpack("i", fcntl.ioctl(client, termios.TIOCOUTQ, b"\0" * 4))[0]:
                time.sleep(0.01)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.close()

    return _server(handle)


def _search(certificate, port):
    context = finder._context()
    context.load_verify_locations(certificate / f"{SITE}.pem")
    return finder.find(SITE, port=port, context=context, resolve=lambda *a, **k: "127.0.0.1",
                       ordinary=lambda site: "127.0.0.1")


# ── Find What Works ──────────────────────────────────────────────────────────
@pytest.mark.parametrize("cap", [16_384, 40_000])   # inside the first record, and later
@pytest.mark.parametrize("reset", [False, True])
def test_a_site_cut_off_partway_does_not_count_as_working(certificate, monkeypatch, reset, cap):
    monkeypatch.setattr(finder, "STALL_TIMEOUT", 0.7)
    monkeypatch.setattr(finder, "ATTEMPT_TIMEOUT", 1.5)
    results = _search(certificate, _capped(_page_site(certificate), cap, reset))
    assert not any(a.ok for a in results)
    kind, row = finder.verdict(results)
    assert kind == "cut-off" and row.problem == finder.CUT_OFF
    assert cap / 2 < row.received <= cap


def test_a_whole_page_counts_as_working(certificate):
    results = _search(certificate, _page_site(certificate))
    assert all(a.ok and a.received >= finder.ENOUGH for a in results)
    assert finder.verdict(results)[0] == "direct"


@pytest.mark.parametrize("headers, body", [
    ("Content-Length: 5", b"hello"),
    ("Transfer-Encoding: chunked", b"5\r\nhello\r\n0\r\n\r\n")])
def test_a_short_page_is_complete_even_if_the_site_stays_connected(certificate, headers, body):
    began = time.monotonic()
    results = _search(certificate, _page_site(certificate, headers, body, linger=True))
    assert all(a.ok and a.received < finder.ENOUGH for a in results)
    assert time.monotonic() - began < finder.STALL_TIMEOUT


def test_a_page_shorter_than_promised_was_cut_off(certificate):
    results = _search(certificate, _page_site(certificate, "Content-Length: 90000", b"x" * 100))
    assert {a.problem for a in results} == {finder.CUT_OFF}


def test_a_redirect_within_the_site_is_followed_to_the_page(certificate, monkeypatch):
    """The home address of many sites only redirects, which downloads nothing."""
    monkeypatch.setattr(finder, "STALL_TIMEOUT", 0.7)
    monkeypatch.setattr(finder, "ATTEMPT_TIMEOUT", 1.5)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate / f"{SITE}.pem", certificate / f"{SITE}.key")

    def handle(raw):
        try:
            with context.wrap_socket(raw, server_side=True) as conn:
                if conn.recv(4096).startswith(b"GET / "):
                    conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /en/?a=1\r\n"
                                 b"Content-Length: 0\r\n\r\n")
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % PAGE
                                 + bytes(PAGE))
        except OSError:
            pass

    port = _server(handle)
    assert finder.verdict(_search(certificate, port))[0] == "direct"
    assert finder.verdict(_search(certificate, _capped(port)))[0] == "cut-off"


@pytest.mark.parametrize("location, target", [
    ("/en/", (SITE, "/en/")), (f"https://www.{SITE}", (f"www.{SITE}", "/")),
    (f"https://www.{SITE}:443/a?b#c", (f"www.{SITE}", "/a?b")),
    ("https://login.example/x", None), (f"http://{SITE}/", None),
    (f"https://{SITE}:8443/", None), (f"https://user@{SITE}/", None),
    ("https://[bad", None), ("/a b", None), ("/a\r\nX: y", None), ("", None)])
def test_only_redirects_within_the_site_are_followed(location, target):
    assert finder.same_site_target(SITE, "/", location) == target


# ── The proxy ────────────────────────────────────────────────────────────────
def _download(certificate, port, tmp_path, shape=shaping.AUTO, patience=1.5, until=None):
    """Load a page through HelloShard. Returns (bytes received, log lines).
    Waits up to ten seconds for a line with `until`, if given."""
    log = queue.Queue()
    memory = learned.Learned(tmp_path / "learned.json")
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        client, _ = listener.accept()
        proxy.handle_client(client, False, 2, log, shape=shape, memory=memory)

    threading.Thread(target=serve, daemon=True).start()
    raw = socket.create_connection(listener.getsockname())
    raw.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % port)
    while not raw.recv(1, socket.MSG_PEEK) or raw.recv(4096)[-4:] != b"\r\n\r\n":
        pass
    raw.settimeout(patience)
    got = 0
    context = ssl.create_default_context(cafile=str(certificate / f"{SITE}.pem"))
    try:
        with context.wrap_socket(raw, server_hostname=SITE) as tls:
            tls.sendall(b"GET / HTTP/1.1\r\n\r\n")
            while data := tls.recv(65536):
                got += len(data)
    except (OSError, ssl.SSLError):
        pass
    finally:
        listener.close()
    lines, deadline = [], time.monotonic() + (10 if until else 0.1)
    while time.monotonic() < deadline and not any(until and until in m[1] for m in lines):
        time.sleep(0.02)
        lines += _messages(log)
    return got, lines


@pytest.mark.parametrize("shape", [shaping.AUTO, shaping.RECORDS])
@pytest.mark.parametrize("reset", [False, True])
def test_activity_says_when_a_connection_is_cut_off(certificate, tmp_path, monkeypatch,
                                                    shape, reset):
    monkeypatch.setattr(proxy, "STALL_WAIT", 0.5)
    got, lines = _download(certificate, _capped(_page_site(certificate), reset=reset),
                           tmp_path, shape, patience=10 if reset else 1.5,
                           until="stopped partway")
    assert got < PAGE
    cut = [text for level, text in lines if level == "WARNING" and "stopped partway" in text]
    assert cut == ["127.0.0.1: the connection stopped partway, after 16 KB"]


def test_activity_stays_quiet_about_whole_pages_and_idle_connections(certificate, tmp_path,
                                                                     monkeypatch):
    monkeypatch.setattr(proxy, "STALL_WAIT", 0.3)
    got, lines = _download(certificate, _page_site(certificate, linger=True), tmp_path)
    assert got > PAGE and not [line for line in lines if line[0] == "WARNING"]


HALF_A_RECORD = b"\x17\x03\x03\x40\x00" + b"x" * 8000


def _connected():
    listener = socket.create_server(("127.0.0.1", 0))
    ours = socket.create_connection(listener.getsockname())
    theirs, _ = listener.accept()
    listener.close()
    return ours, theirs


@pytest.mark.parametrize("ending, reported", [
    ("close", 1), ("reset", 1), ("reset while uploading", 1), ("browser leaves", 0)])
def test_every_way_to_break_off_a_record_is_reported(ending, reported):
    for _again in range(10):
        browser, client = _connected()
        remote, site = _connected()
        told = []
        relay = threading.Thread(target=proxy.relay, args=(client, remote), daemon=True, kwargs={
            "records": Records(), "cut_off": lambda told=told: told.append(1)})
        relay.start()
        site.sendall(HALF_A_RECORD)
        browser.settimeout(5)
        got = 0
        while got < len(HALF_A_RECORD):
            got += len(browser.recv(65536))

        def upload(browser=browser):
            try:
                while True:
                    browser.sendall(bytes(1000))
            except OSError:
                pass

        if ending == "reset while uploading":
            threading.Thread(target=upload, daemon=True).start()
        if ending == "browser leaves":
            browser.close()
            site.settimeout(5)
            assert site.recv(100) == b""        # the site hears of it, then stops
        if ending.startswith("reset"):
            site.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        site.close()
        relay.join(0.3 if ending == "close" else 5)     # a close leaves uploads open
        for sock in (browser, client, remote):
            sock.close()
        assert len(told) == reported


def test_records_are_followed_across_any_split():
    record = b"\x17\x03\x03\x00\x05hello"
    for size in (1, 3, 5, 7, 1000):
        records = Records()
        data = record * 3
        for i in range(0, len(data), size):
            records.feed(data[i:i + size])
        assert not records.partial
        records.feed(record[:4])
        assert records.partial
        records.feed(record[4:7])
        assert records.partial
    other = Records()
    other.feed(b"SSH-2.0-something")
    assert not other.partial


# ── Dead sites ───────────────────────────────────────────────────────────────
def _silent():
    held = []
    return _server(held.append)


def _hello_through_proxy(port, memory, log):
    from test_finder import _client_hello
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        client, _ = listener.accept()
        proxy.handle_client(client, False, 2, log, shape=shaping.AUTO, memory=memory)

    threading.Thread(target=serve, daemon=True).start()
    with socket.create_connection(listener.getsockname()) as raw:
        raw.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % port)
        raw.recv(4096)
        began = time.monotonic()
        raw.sendall(_client_hello())
        raw.settimeout(30)
        data = raw.recv(4096)
        return data, time.monotonic() - began


def test_a_dead_site_gives_up_within_one_limit_and_faster_the_next_time(tmp_path, monkeypatch):
    assert proxy.REPLY_LIMIT <= 10 and proxy.RETRY_LIMIT <= 3
    monkeypatch.setattr(proxy, "REPLY_LIMIT", 2.0)
    monkeypatch.setattr(proxy, "RETRY_LIMIT", 0.8)
    memory, port = learned.Learned(tmp_path / "l.json"), _silent()
    log = queue.Queue()
    data, seconds = _hello_through_proxy(port, memory, log)
    assert data == b"" and 1.8 < seconds < 2.6
    assert sum(m[0] == "WARNING" for m in _messages(log)) == len(learned.ORDER) - 1
    data, seconds = _hello_through_proxy(port, memory, log)
    assert data == b"" and 0.6 < seconds < 1.3
    memory.forget_failures()
    assert _hello_through_proxy(port, memory, log)[1] > 1.8


def test_a_slow_site_still_answers_the_first_method(tmp_path, monkeypatch):
    """The next method starts while the first may still be answered."""
    monkeypatch.setattr(proxy, "REPLY_LIMIT", 2.0)
    seen = []

    def handle(conn):
        seen.append(conn)
        first = len(seen) == 1
        conn.recv(65536)
        if first:
            time.sleep(1.2)
            conn.sendall(b"\x16\x03\x03\x00\x01x")

    memory = learned.Learned(tmp_path / "l.json")
    data, seconds = _hello_through_proxy(_server(handle), memory, queue.Queue())
    assert data == b"\x16\x03\x03\x00\x01x" and seconds < 1.7
    assert len(memory) == 0


def test_a_site_that_recovers_is_no_longer_hurried(tmp_path):
    memory = learned.Learned(tmp_path / "l.json")
    memory.failed("A.org")
    assert memory.failed_lately("a.org")
    memory.worked("a.org", shaping.SPLIT_NAME, 2)
    assert not memory.failed_lately("a.org")
    memory.failed("a.org")
    memory._failures["a.org"] -= learned.FAILURE_SECONDS + 1
    assert not memory.failed_lately("a.org")
    assert not (tmp_path / "l.json").exists()       # never written down

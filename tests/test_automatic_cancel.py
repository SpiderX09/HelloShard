"""An app that leaves during Automatic must not penalize the next connection."""
import queue
import select
import socket
import struct
import threading
from contextlib import contextmanager

import pytest

from helloshard import learned, proxy, shaping
from test_finder import _client_hello, _messages

HOST = "127.0.0.1"


def _reset(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def _close(sock):
    """The ordinary way to leave, which most apps use."""
    sock.close()


leaving = pytest.mark.parametrize("leave", [_reset, _close])


@contextmanager
def _request(tmp_path):
    log = queue.Queue()
    memory = learned.Learned(tmp_path / "learned.json")
    tracked = []
    with socket.create_server((HOST, 0)) as origin, socket.create_server((HOST, 0)) as local:
        origin.settimeout(3)
        with socket.create_connection(local.getsockname(), timeout=3) as app:
            client, _ = local.accept()
            worker = threading.Thread(
                target=proxy.handle_client, args=(client, False, 1, log),
                kwargs=dict(shape=shaping.AUTO, memory=memory, track=tracked.append),
                daemon=True)
            worker.start()
            app.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % origin.getsockname()[1])
            reply = b""
            while not reply.endswith(b"\r\n\r\n"):
                chunk = app.recv(1024)
                assert chunk
                reply += chunk
            assert reply.startswith(b"HTTP/1.1 200")
            hello = _client_hello()
            app.sendall(hello)
            first, _ = origin.accept()
            with first:
                with first.makefile("rb", buffering=8192) as stream:
                    first.settimeout(3)
                    assert stream.read(len(hello)) == hello
                yield app, first, origin, worker
        worker.join(2)
        assert not worker.is_alive()
        assert all(sock.fileno() == -1 for sock in tracked)
        assert not memory.failed_lately(HOST)
        assert memory.get(HOST) is None
        assert not [event for event in _messages(log) if event[0] == "ERROR"]


@leaving
def test_leaving_stops_silent_attempt(tmp_path, leave):
    with _request(tmp_path) as (app, first, origin, worker):
        leave(app)
        worker.join(1)
        assert not worker.is_alive()
        assert first.recv(1) == b""
        origin.setblocking(False)
        with pytest.raises(BlockingIOError):
            origin.accept()


@leaving
def test_leaving_closes_all_pending_attempts(tmp_path, monkeypatch, leave):
    monkeypatch.setattr(proxy, "REPLY_LIMIT", 4)
    with _request(tmp_path) as (app, first, origin, worker):
        second, _ = origin.accept()
        with second:
            second.settimeout(2)
            assert second.recv(4096)
            leave(app)
            worker.join(1)
            assert not worker.is_alive()
            assert first.recv(1) == b""
            while second.recv(4096):
                pass


@leaving
def test_leaving_during_retry_lookup(tmp_path, monkeypatch, leave):
    with _request(tmp_path) as (app, first, origin, worker):
        lookup = proxy.dns.connection_targets
        cancelled = threading.Event()

        def cancel(*args, **kwargs):
            leave(app)
            cancelled.set()
            return lookup(*args, **kwargs)

        monkeypatch.setattr(proxy.dns, "connection_targets", cancel)
        _reset(first)
        assert cancelled.wait(2)
        worker.join(1)
        assert not worker.is_alive()
        origin.setblocking(False)
        with pytest.raises(BlockingIOError):
            origin.accept()


def test_queued_data_still_allows_replies(tmp_path):
    with _request(tmp_path) as (app, first, _origin, _worker):
        app.sendall(b"queued")
        reply = b"\x16\x03\x03\x00\x01\x02"
        first.sendall(reply)
        with app.makefile("rb") as stream:
            assert stream.read(len(reply)) == reply
        app.shutdown(socket.SHUT_WR)
        with first.makefile("rb") as stream:
            assert stream.read(6) == b"queued"


def test_half_close_before_a_hello_still_allows_replies(tmp_path):
    """Something other than TLS may finish sending first and then wait."""
    log = queue.Queue()
    memory = learned.Learned(tmp_path / "learned.json")
    with socket.create_server((HOST, 0)) as origin, socket.create_server((HOST, 0)) as local, \
            socket.create_connection(local.getsockname(), timeout=3) as app:
        client, _ = local.accept()
        app.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\nhello" % origin.getsockname()[1])
        app.shutdown(socket.SHUT_WR)
        worker = threading.Thread(
            target=proxy.handle_client, args=(client, False, 1, log),
            kwargs=dict(shape=shaping.AUTO, memory=memory), daemon=True)
        worker.start()
        origin.settimeout(3)
        site, _ = origin.accept()
        with site:
            site.settimeout(3)
            with site.makefile("rb") as stream:
                assert stream.read() == b"hello"
            site.sendall(b"answer")
        with app.makefile("rb") as stream:
            assert stream.read().endswith(b"\r\n\r\nanswer")
        worker.join(2)
        assert not worker.is_alive()


def test_reset_during_failed_initial_lookup(tmp_path, monkeypatch):
    log = queue.Queue()
    memory = learned.Learned(tmp_path / "learned.json")
    with socket.create_server((HOST, 0)) as local, \
            socket.create_connection(local.getsockname()) as app:
        client, _ = local.accept()

        def lookup(*args, **kwargs):
            _reset(app)
            raise OSError("lookup failed")

        monkeypatch.setattr(proxy.dns, "connection_targets", lookup)
        app.sendall(b"CONNECT site.test:443 HTTP/1.1\r\n\r\n")
        proxy.handle_client(client, False, 1, log, shape=shaping.AUTO, memory=memory)
        assert [event.kind for event in _messages(log)] == ["connect"]


def test_client_hangup_wins_over_simultaneous_reply():
    client, app = socket.socketpair()
    remote, site = socket.socketpair()
    with client, app, remote, site:
        poller = proxy._remote_poller(client)
        poller.register(remote, select.POLLIN)
        site.sendall(b"reply")
        app.close()
        with pytest.raises(proxy._ClientGone):
            proxy._wait_remote(poller, client, 1)

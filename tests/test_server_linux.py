"""Linux proxy lifecycle checks with the GNOME adapter isolated."""
from __future__ import annotations

import errno
import queue
import socket
import threading

import pytest

import helloshard.server as server_module
from helloshard.server import ProxyServer


@pytest.fixture
def proxy_adapter(monkeypatch):
    calls = []
    monkeypatch.setattr(server_module, "recover_orphaned_proxy", lambda: None)
    monkeypatch.setattr(server_module, "proxy_enable",
                        lambda addr, skip=(): calls.append(("enable", addr)) or None)
    monkeypatch.setattr(server_module, "proxy_restore",
                        lambda: calls.append(("restore",)) or "restored")
    monkeypatch.setattr(server_module, "handle_client",
                        lambda client, *args, **kwargs: client.close())
    return calls


def test_start_uses_bound_port_and_stop_restores_proxy(proxy_adapter):
    server = ProxyServer()
    server.start(0, 2, False)
    port = server.port
    assert port and server.addr == f"127.0.0.1:{port}"
    assert proxy_adapter == [("enable", server.addr)]

    client = socket.create_connection(("127.0.0.1", port), timeout=2)
    client.close()
    server.stop()

    assert proxy_adapter == [("enable", f"127.0.0.1:{port}"), ("restore",)]
    assert not server.has_session


def test_failed_proxy_apply_closes_listener_and_restores(monkeypatch):
    calls = []
    monkeypatch.setattr(server_module, "proxy_enable",
                        lambda addr, skip=(): (_ for _ in ()).throw(OSError("apply failed")))
    monkeypatch.setattr(server_module, "proxy_restore",
                        lambda: calls.append("restore") or "already")
    server = ProxyServer()

    with pytest.raises(OSError, match="apply failed"):
        server.start(0, 2, False)

    assert calls == ["restore"]
    assert server._sock is None
    assert server._thread is None
    assert not server.has_session


def test_fatal_accept_error_fails_safe_and_restores(proxy_adapter):
    class BrokenListener:
        def accept(self):
            raise OSError(errno.EBADF, "listener failed")

        def close(self):
            pass

    server = ProxyServer()
    server.log_q = queue.Queue()
    server._sock = BrokenListener()
    server._thread = threading.current_thread()

    server._run(2, False)

    assert server.take_unexpected_stop()
    assert not server.take_unexpected_stop()
    assert not server.has_session
    assert ("ERROR", "Accept error — proxy stopped unexpectedly.") in list(server.log_q.queue)
    assert proxy_adapter == [("restore",)]


def test_occupied_port_never_changes_desktop_settings(proxy_adapter):
    server = ProxyServer()
    with socket.create_server(("127.0.0.1", 0)) as occupied:
        with pytest.raises(OSError) as caught:
            server.start(occupied.getsockname()[1], 2, True)
        assert caught.value.errno == errno.EADDRINUSE
    assert not server.has_session
    assert not proxy_adapter


def test_start_keeps_resolver_query_out_of_activity(proxy_adapter):
    server = ProxyServer()
    server.start(0, 2, True, doh_url="https://resolver.test?key=private-query")
    try:
        assert "private-query" not in str(server.log_q.drain(20))
    finally:
        server.stop()

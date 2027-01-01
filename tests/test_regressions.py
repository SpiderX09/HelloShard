"""Regression tests for bugs fixed in 1.2.1+linux15."""
from __future__ import annotations

import json
import queue
import socket
import threading
import time

import pytest

import helloshard.app as app
import helloshard.dns as dns
import helloshard.dns_message as dns_message
import helloshard.dns_rules as dns_rules
import helloshard.dns_secure as dns_secure
import helloshard.dns_state as dns_state
import helloshard.routes as routes
import helloshard.linuxproxy as linuxproxy
import helloshard.proxy as proxy
import helloshard.server as server_module
from helloshard import events


def _serve(handler):
    listener = socket.create_server(("127.0.0.1", 0))

    def loop():
        while True:
            client, _ = listener.accept()
            threading.Thread(target=handler, args=(client,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1]


def _client():
    port = _serve(lambda c: proxy.handle_client(c, False, 2, queue.Queue()))
    client = socket.create_connection(("127.0.0.1", port))
    client.settimeout(3)
    return client


def _read_until_closed(sock):
    data = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            return data
        data += chunk


def _connect(client, port, extra=b""):
    client.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % port + extra)
    # One byte at a time: the tunnel's first data may follow immediately.
    reply = b""
    while not reply.endswith(b"\r\n\r\n"):
        byte = client.recv(1)
        assert byte, reply
        reply += byte
    assert reply.startswith(b"HTTP/1.1 200")


# ── Tunnels ──────────────────────────────────────────────────────────────────

def test_server_first_protocols_do_not_hang():
    def ssh(sock):
        sock.sendall(b"SSH-2.0-test\r\n")
        sock.recv(1)

    client = _client()
    _connect(client, _serve(ssh))
    assert client.recv(100) == b"SSH-2.0-test\r\n"


def test_data_sent_with_connect_is_not_lost():
    client = _client()
    _connect(client, _serve(lambda s: s.sendall(b"got:" + s.recv(99))), b"early")
    assert client.recv(100) == b"got:early"


def test_small_consecutive_messages_are_not_held_back():
    # Without TCP_NODELAY towards the browser, the second message waits about
    # 40 ms for the browser's delayed acknowledgement of the first.
    def two_part_replies(sock):
        # The site must not add the same delay itself.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while sock.recv(1):
            sock.sendall(b"a")
            time.sleep(0.002)  # keep the relay from reading both at once
            sock.sendall(b"b")

    client = _client()
    _connect(client, _serve(two_part_replies))
    waits = []
    for _ in range(15):
        started = time.monotonic()
        client.sendall(b"?")
        reply = b""
        while len(reply) < 2:
            chunk = client.recv(2 - len(reply))
            assert chunk
            reply += chunk
        waits.append(time.monotonic() - started)
        assert reply == b"ab"
    client.close()
    # The median ignores a few slow rounds on a busy computer.
    assert sorted(waits)[len(waits) // 2] < 0.025, waits


def test_half_close_still_delivers_the_reply():
    def reply_after_eof(sock):
        body = _read_until_closed(sock)
        sock.sendall(b"len=%d" % len(body))
        sock.close()

    client = _client()
    _connect(client, _serve(reply_after_eof))
    client.sendall(b"x" * 5000)
    client.shutdown(socket.SHUT_WR)
    assert _read_until_closed(client) == b"len=5000"


@pytest.mark.parametrize("upload", [True, False], ids=["upload", "download"])
def test_half_close_idle_time_starts_at_eof(monkeypatch, upload):
    # Jump the relay clock while keeping socket timeouts on real time.
    from types import SimpleNamespace

    now = 0
    monkeypatch.setattr(proxy, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(proxy, "_POLL_SECONDS", 0.01)
    client, left = socket.socketpair()
    right, server = socket.socketpair()
    sender, receiver = (client, server) if upload else (server, client)
    with client, left, right, server:
        client.settimeout(2)
        server.settimeout(2)
        worker = threading.Thread(target=proxy.relay, args=(left, right), daemon=True)
        worker.start()
        try:
            receiver.sendall(b"ready")
            assert sender.recv(5) == b"ready"
            now += proxy.HALF_CLOSE_TIMEOUT + 1
            sender.sendall(b"end")
            sender.shutdown(socket.SHUT_WR)
            assert _read_until_closed(receiver) == b"end"
            # Several polls pass before the final reply starts.
            assert not proxy._readable(sender, 0.1)
            now += proxy.HALF_CLOSE_TIMEOUT - 1
            receiver.sendall(b"a")
            assert sender.recv(1) == b"a"
            assert not proxy._readable(sender, 0.1)
            now += 2
            assert not proxy._readable(sender, 0.1)
            receiver.sendall(b"b")
            assert sender.recv(1) == b"b"
            assert not proxy._readable(sender, 0.1)
            # The remaining side never sends EOF. It must still time out.
            now += proxy.HALF_CLOSE_TIMEOUT + 1
            assert sender.recv(1) == b""
        finally:
            client.close()
            server.close()
            worker.join(2)
        assert not worker.is_alive()


@pytest.mark.parametrize("stalled", ["first_read", "full_send_buffer"])
def test_half_close_releases_stalled_relay(monkeypatch, stalled):
    monkeypatch.setattr(proxy, "HALF_CLOSE_TIMEOUT", 0.2)
    monkeypatch.setattr(proxy, "_POLL_SECONDS", 0.01)
    client, left = socket.socketpair()
    right, server = socket.socketpair()
    with client, left, right, server:
        client.settimeout(2)
        if stalled == "full_send_buffer":
            # Ensure sendall will block even on a fast loopback connection.
            right.setblocking(False)
            with pytest.raises(BlockingIOError):
                while True:
                    right.send(b"x" * 4096)
            right.setblocking(True)
            client.sendall(b"pending")

        def first():
            data = proxy._read_client_hello(left, b"")
            if data:
                right.sendall(data)

        worker = threading.Thread(target=proxy.relay, args=(left, right, first), daemon=True)
        worker.start()
        try:
            server.shutdown(socket.SHUT_WR)
            assert client.recv(1) == b""
            worker.join(2)
            assert not worker.is_alive()
        finally:
            client.close()
            server.close()
            worker.join(2)


def test_split_client_hello_is_reassembled():
    ours, theirs = socket.socketpair()
    record = b"\x16\x03\x01" + (600).to_bytes(2, "big") + b"\x01" + b"h" * 599

    def send():
        for part in (record[:3], record[3:200], record[200:]):
            theirs.sendall(part)
            time.sleep(0.05)

    threading.Thread(target=send, daemon=True).start()
    assert proxy._read_client_hello(ours, b"") == record
    assert proxy.is_client_hello(record)


# ── Plain HTTP ───────────────────────────────────────────────────────────────

def test_reused_connection_never_reaches_the_wrong_site():
    seen = []

    def site(sock):
        # Deliberately ignores "Connection: close".
        while True:
            data = sock.recv(4096)
            if not data:
                return
            seen.append(data)
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA")

    port = _serve(site)
    client = _client()
    client.sendall(b"GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: a\r\n\r\n" % port)
    assert client.recv(4096).endswith(b"A")
    client.sendall(b"GET http://other.example/secret HTTP/1.1\r\nHost: b\r\n\r\n")
    assert client.recv(4096) == b""
    assert len(seen) == 1 and b"Connection: close" in seen[0]


def test_post_body_is_forwarded_in_full():
    received = []

    def site(sock):
        data = b""
        while not data.endswith(b"END"):
            data += sock.recv(65536)
        received.append(data)
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        sock.close()

    body = b"b" * 100000 + b"END"
    client = _client()
    client.sendall(b"POST http://127.0.0.1:%d/ HTTP/1.1\r\nContent-Length: %d\r\n\r\n"
                   % (_serve(site), len(body)))
    client.sendall(body)
    assert _read_until_closed(client).endswith(b"ok")
    assert received[0].endswith(b"\r\n\r\n" + body)


def test_body_length_is_unknown_for_chunked_upgrade_and_bad_values():
    assert proxy._body_length(b"Host: a\r\n\r\n") == 0
    assert proxy._body_length(b"Content-Length: 12\r\n\r\n") == 12
    for line in (b"Transfer-Encoding: chunked", b"Upgrade: websocket", b"Content-Length: x"):
        assert proxy._body_length(line + b"\r\n\r\n") is None


def test_loops_through_any_loopback_name_are_refused():
    for host in ("127.0.0.1", "127.0.0.2", "localhost", "LOCALHOST.", "::1",
                 "[::1]", "0.0.0.0", "a.localhost"):
        assert proxy._is_own_port(host, 8881, 8881), host
    assert not proxy._is_own_port("127.0.0.1", 80, 8881)
    assert not proxy._is_own_port("example.com", 8881, 8881)


# ── DNS ──────────────────────────────────────────────────────────────────────

def test_blocked_doh_server_is_tried_last_next_time(monkeypatch):
    asked = []

    def fake_get(host, *_args, **_kwargs):
        asked.append(host)
        if host == "1.1.1.1":
            raise OSError("blocked")
        return 200, b"x" * 12

    dns_state.clear_caches()
    monkeypatch.setattr(dns_secure, "_fragmented_https_get", fake_get)
    monkeypatch.setattr(routes, "skip_unroutable", lambda ip: False)
    monkeypatch.setattr(dns_message, "parse_response",
                        lambda *_: (dns_message.OK, ("192.0.2.1", 60)))
    for _ in range(2):
        assert dns_secure.doh_lookup("a.example", "A", 1, queue.Queue())[0] == dns_message.OK
    dns_state.clear_caches()
    assert asked == ["1.1.1.1", "8.8.8.8", "8.8.8.8"]


def test_simultaneous_lookups_share_one_result_and_one_failure(monkeypatch):
    calls = []

    def slow(hostname, *_args, **_kwargs):
        calls.append(hostname)
        time.sleep(0.2)
        raise OSError("down")

    monkeypatch.setattr(dns, "_resolve_name", slow)
    errors = []

    def ask():
        try:
            dns._resolve_shared("a.example", True, queue.Queue(), None)
        except OSError as exc:
            errors.append(str(exc))

    threads = [threading.Thread(target=ask) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert calls == ["a.example"] and errors == ["down"] * 8
    assert not dns_state.inflight


def test_local_names_use_the_system_resolver(tmp_path, monkeypatch):
    hosts = tmp_path / "hosts"
    hosts.write_text("::1 dev.example.com\n10.0.0.5 dev.example.com # note\n")
    monkeypatch.setattr(dns_rules, "_HOSTS_FILE", str(hosts))
    monkeypatch.setattr(dns, "_system_lookup", lambda host: "system")
    monkeypatch.setattr(dns, "_resolve_name", lambda *a, **k: "192.0.2.9")
    monkeypatch.setattr(routes, "skip_unroutable", lambda ip: False)
    resolve = lambda host: dns.resolve_doh(host, True, queue.Queue())  # noqa: E731
    assert resolve("dev.example.com") == "10.0.0.5"
    assert resolve("router") == resolve("nas.local") == resolve("tv.lan") == "system"
    assert resolve("example.com") == "192.0.2.9"


def test_doh_url_validation():
    assert dns_secure.validate_custom_doh_url("  ") is None
    assert dns_secure.validate_custom_doh_url(" https://dns.example/x ") == "https://dns.example/x"
    for bad in ("http://dns.example/", "dns.example", "https://dns.example/a b",
                "https://u:p@dns.example/", "https://dns.example:99999/"):
        with pytest.raises(ValueError):
            dns_secure.validate_custom_doh_url(bad)


# ── Session and system proxy ─────────────────────────────────────────────────

def test_stop_ends_open_connections_promptly(monkeypatch):
    monkeypatch.setattr(server_module, "proxy_enable", lambda addr, skip=(): None)
    monkeypatch.setattr(server_module, "proxy_restore", lambda: "restored")
    quiet = _serve(lambda sock: sock.recv(1))
    server = server_module.ProxyServer()
    server.start(0, 2, False)
    client = socket.create_connection(("127.0.0.1", server.port))
    client.settimeout(3)
    _connect(client, quiet)
    assert server.connections == (1, 1)

    begun = time.monotonic()
    server.stop()
    assert client.recv(1) == b""
    assert time.monotonic() - begun < 0.8
    deadline = time.monotonic() + 3
    while server.connections[0] and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.connections == (0, 1)


def test_stop_without_a_session_logs_nothing(monkeypatch):
    monkeypatch.setattr(server_module, "proxy_restore", lambda: "already")
    server = server_module.ProxyServer()
    server.stop()
    assert server.log_q.empty()


def _fake_gsettings(tmp_path, monkeypatch, **changes):
    defaults = {"mode": "'none'", "port": "0", "enabled": "false", "ignore-hosts": "@as []"}
    values = {f"{s}|{k}": defaults.get(k, "''") for s, k in linuxproxy._TOUCH}
    values.update(changes)
    order = []
    monkeypatch.setattr(linuxproxy, "_ensure_gnome", lambda: None)
    monkeypatch.setattr(linuxproxy, "_STATE_DIR", tmp_path)
    monkeypatch.setattr(linuxproxy, "_BASELINE", tmp_path / "proxy-restore.json")
    monkeypatch.setattr(linuxproxy, "_LOCK", tmp_path / "proxy-restore.lock")
    monkeypatch.setattr(linuxproxy, "_get", lambda s, k: values[f"{s}|{k}"])

    def put(schema, key, value):
        order.append(key)
        values[f"{schema}|{key}"] = value

    monkeypatch.setattr(linuxproxy, "_set", put)
    return values, order


def test_proxy_mode_is_switched_on_last_and_off_first(tmp_path, monkeypatch):
    values, order = _fake_gsettings(tmp_path, monkeypatch,
                                    **{"org.gnome.system.proxy|mode": "'none'"})
    linuxproxy.proxy_enable("127.0.0.1:8881")
    assert order[-1] == "mode"
    order.clear()
    assert linuxproxy.proxy_restore() == "restored"
    assert order[0] == "mode"
    assert values["org.gnome.system.proxy|mode"] == "'none'"


def test_a_leftover_of_our_own_is_never_restored(tmp_path, monkeypatch):
    root = "org.gnome.system.proxy"
    values, _order = _fake_gsettings(tmp_path, monkeypatch, **{
        f"{root}|mode": "'manual'", f"{root}.http|host": "'127.0.0.1'",
        f"{root}.http|port": "8881"})
    assert not linuxproxy.proxy_enable("127.0.0.1:8881"), "it is nobody's own proxy"
    linuxproxy.proxy_restore()
    assert values[f"{root}|mode"] == "'none'"


def test_another_programs_socks_and_ftp_proxy_are_off_while_on(tmp_path, monkeypatch):
    # Left by a program that no longer runs. In manual mode Firefox sends
    # wss:// to the SOCKS proxy, so Discord's QR login hung (2.9.2).
    root = "org.gnome.system.proxy"
    left = {f"{root}.{kind}|{key}": value for kind in ("socks", "ftp")
            for key, value in (("host", "'127.0.0.1'"), ("port", "10808"))}
    values, order = _fake_gsettings(tmp_path, monkeypatch,
                                    **{f"{root}|mode": "'none'"}, **left)
    linuxproxy.proxy_enable("127.0.0.1:8881")
    for kind in ("socks", "ftp"):
        assert values[f"{root}.{kind}|host"] == "''"
        assert values[f"{root}.{kind}|port"] == "0"
    assert order[-1] == "mode"     # never manual with the old SOCKS proxy
    assert linuxproxy.proxy_restore() == "restored"
    assert {ident: values[ident] for ident in left} == left
    assert values[f"{root}|mode"] == "'none'"


def test_a_socks_proxy_set_while_on_is_left_in_place(tmp_path, monkeypatch):
    root = "org.gnome.system.proxy"
    values, _order = _fake_gsettings(tmp_path, monkeypatch, **{f"{root}|mode": "'none'"})
    linuxproxy.proxy_enable("127.0.0.1:8881")
    values[f"{root}.socks|host"] = "'proxy.example'"
    values[f"{root}.socks|port"] = "1080"
    linuxproxy.proxy_restore()
    assert values[f"{root}.socks|host"] == "'proxy.example'"
    assert values[f"{root}.socks|port"] == "1080"


def test_a_recovery_file_from_2_9_2_still_restores(tmp_path, monkeypatch):
    # Written before HelloShard emptied the SOCKS and FTP proxy, then a crash
    # and an update: the login task must still put everything else back.
    root = "org.gnome.system.proxy"
    values, _order = _fake_gsettings(tmp_path, monkeypatch, **{
        f"{root}|mode": "'none'", f"{root}.socks|host": "'127.0.0.1'",
        f"{root}.socks|port": "10808"})
    linuxproxy.proxy_enable("127.0.0.1:8881")
    path = tmp_path / "proxy-restore.json"
    data = json.loads(path.read_text())
    for side in ("original", "applied"):
        for kind in ("socks", "ftp"):
            for key in ("host", "port"):
                del data[side][f"{root}.{kind}|{key}"]
    path.write_text(json.dumps(data))
    values[f"{root}.socks|host"], values[f"{root}.socks|port"] = "'127.0.0.1'", "10808"
    assert linuxproxy.recover_orphaned_proxy() == "restored"
    assert values[f"{root}|mode"] == "'none'"
    assert values[f"{root}.socks|port"] == "10808"
    assert not path.exists()


def test_login_recovery_leaves_a_running_app_alone(monkeypatch):
    calls = []
    monkeypatch.setattr(app, "recover_orphaned_proxy", lambda: calls.append(1))
    monkeypatch.setattr(app, "acquire_app_lock", lambda: False)
    assert app.main(["--recover"]) == 0 and not calls
    monkeypatch.setattr(app, "acquire_app_lock", lambda: True)
    assert app.main(["--recover"]) == 0 and calls == [1]


def test_ipv6_hosts_get_friendly_log_lines():
    assert events.shown(events.connect("2001:db8::1", 443)) == ("CONN", "[2001:db8::1]")
    assert events.shown(events.failed("2001:db8::1", 443, TimeoutError("timed out"))) == (
        "ERROR", "2001:db8::1: no answer in time")

"""Exercise actual route changes without touching the desktop's network.

Run python3 tests/transitions.py on Linux with iproute2, PyGObject and
unprivileged network namespaces. Change only the child’s private loopback
addresses and routes.
"""
from pathlib import Path
import os
import socket
import subprocess
import sys
import tempfile
import time


def run(parent_namespace):
    if os.stat("/proc/self/ns/net").st_ino == parent_namespace:
        raise RuntimeError("Refusing to change routes outside the test namespace")
    from gi.repository import Gio, GLib
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from helloshard import dns, server

    def ip(*args):
        subprocess.run(["ip", *args], check=True, timeout=5)

    def wait_for(condition, message):
        end = time.monotonic() + 5
        while not condition():
            if time.monotonic() >= end:
                raise AssertionError(message)
            GLib.MainContext.default().iteration(False)
            time.sleep(0.01)

    ip("link", "set", "lo", "up")
    proxy = server.ProxyServer()
    monitor = Gio.NetworkMonitor.get_default()

    def changed(*_args):
        dns.clear_caches()
        proxy.network_changed()

    monitor.connect("network-changed", changed)
    # The kernel selects a route without sending a packet. Cache the offline
    # result first: each transition must cause the monitor to refresh it.
    def routes():
        return dns._family_usable(socket.AF_INET), dns._family_usable(socket.AF_INET6)

    assert routes() == (False, False)

    def connect_ipv4():
        ip("addr", "add", "192.0.2.4/32", "dev", "lo")
        ip("route", "add", "default", "dev", "lo", "src", "192.0.2.4")
        wait_for(lambda: routes() == (True, False), "IPv4 route not detected")

    def disconnect_ipv4():
        ip("addr", "del", "192.0.2.4/32", "dev", "lo")
        wait_for(lambda: routes() == (False, False), "outage not detected")

    connect_ipv4()

    with socket.create_server(("127.0.0.1", 0)) as site:
        with socket.create_connection(site.getsockname(), timeout=2,
                                      source_address=("192.0.2.4", 0)) as old, \
                site.accept()[0] as peer, \
                socket.create_connection(site.getsockname(), timeout=2) as kept, \
                site.accept()[0] as other:
            proxy._conns.add(old)
            proxy._conns.add(kept)
            peer.settimeout(2)
            other.settimeout(2)
            disconnect_ipv4()
            connect_ipv4()
            old.sendall(b"a")
            assert peer.recv(1) == b"a"

            disconnect_ipv4()
            ip("-6", "addr", "add", "2001:db8::1/128", "dev", "lo", "nodad")
            ip("-6", "route", "add", "default", "dev", "lo", "src", "2001:db8::1")
            wait_for(lambda: routes() == (False, True), "IPv6 switch not detected")
            assert old.recv(1) == b"", "the socket with the lost address stayed open"
            kept.sendall(b"b")
            assert other.recv(1) == b"b", "an unrelated connection was interrupted"
    print("Isolated network test passed: offline, IPv4, reconnect, IPv6 and stream retention")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, XDG_STATE_HOME=home, XDG_CONFIG_HOME=home,
                   GSETTINGS_BACKEND="keyfile", GIO_USE_NETWORK_MONITOR="netlink")
        namespace = os.stat("/proc/self/ns/net").st_ino
        subprocess.run(["unshare", "-Urn", sys.executable, "-c",
                        f"from transitions import run; run({namespace})"],
                       cwd=Path(__file__).resolve().parent, env=env, check=True, timeout=40)

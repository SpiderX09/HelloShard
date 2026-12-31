"""Exercise actual route changes without touching the desktop's network.

Run python3 tests/transitions.py on Linux with iproute2, sch_netem, PyGObject and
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
    from helloshard import dns_state, routes, server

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
        dns_state.clear_caches()
        proxy.network_changed()

    monitor.connect("network-changed", changed)
    # The kernel selects a route without sending a packet. Cache the offline
    # result first: each transition must cause the monitor to refresh it.
    def usable():
        return routes.family_usable(socket.AF_INET), routes.family_usable(socket.AF_INET6)

    assert usable() == (False, False) and routes.offline()

    def connect_ipv4():
        ip("addr", "add", "192.0.2.4/32", "dev", "lo")
        ip("route", "add", "default", "dev", "lo", "src", "192.0.2.4")
        assert not routes.offline(), "the new route was not seen at once"
        wait_for(lambda: usable() == (True, False), "IPv4 route not detected")

    def disconnect_ipv4():
        ip("addr", "del", "192.0.2.4/32", "dev", "lo")
        assert routes.offline(), "the outage was not seen at once"
        wait_for(lambda: usable() == (False, False), "outage not detected")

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
            wait_for(lambda: usable() == (False, True), "IPv6 switch not detected")
            assert old.recv(1) == b"", "the socket with the lost address stayed open"
            changed()               # the desktop signals one change several times
            assert proxy.health()["ended"] == 1, "one connection was counted again"
            kept.sendall(b"b")
            assert other.recv(1) == b"b", "an unrelated connection was interrupted"
    check_interruption()
    check_sign_in(ip)
    print("Isolated network test passed: offline, IPv4, reconnect, IPv6, stream retention, "
          "Wi-Fi sign-in and a broken link")


def check_interruption():
    """The connection dies for a while without the desktop noticing: no address
    or route changes. A download goes on afterwards, and new sites open."""
    from unittest.mock import patch
    from endurance import BLOCK, transfer, tunnel
    from helloshard import server

    def lose_everything(verb):
        subprocess.run(["tc", "qdisc", verb, "dev", "lo", "root",
                        *(["netem", "loss", "100%"] if verb == "add" else [])],
                       check=True, timeout=5)

    proxy = server.ProxyServer()
    proxy.skip = ()
    with patch("helloshard.server.proxy_enable", return_value=None), \
            patch("helloshard.server.proxy_restore", return_value="restored"):
        proxy.start(0, 2, True)
        try:
            with tunnel(proxy.port) as (client, remote):
                client.settimeout(30)
                transfer(remote, client, BLOCK)
                lose_everything("add")
                remote.sendall(BLOCK)               # the download goes on, unseen
                time.sleep(3)
                client.setblocking(False)
                try:
                    assert not client.recv(1), "data arrived over a dead link"
                    raise AssertionError("the download was cut off")
                except BlockingIOError:
                    pass
                lose_everything("del")
                client.settimeout(30)
                left = len(BLOCK)
                while left:
                    data = client.recv(left)
                    assert data, "the download did not survive"
                    left -= len(data)
                transfer(remote, client, BLOCK)
                with tunnel(proxy.port) as (new, site):
                    transfer(site, new, BLOCK)
        finally:
            proxy.stop()


def check_sign_in(ip):
    """Permission to use a network's own DNS stays on that network, even where
    nothing names the router. Nor may public names lead to its devices."""
    from helloshard import dns_rules, dns_state, server, signin

    server.secure_dns_works = lambda url: False
    proxy = server.ProxyServer()
    proxy._thread = True                    # a session, as far as this needs one
    ip("link", "add", "w0", "type", "veth", "peer", "name", "w1")
    ip("link", "set", "w0", "up")
    ip("link", "set", "w1", "up")

    def join(address, router):
        ip("addr", "flush", "dev", "w0", "scope", "global")
        ip("addr", "add", address, "dev", "w0", *(["nodad"] if ":" in address else []))
        ip("route", "replace", "default", "via", router, "dev", "w0")

    def show_router(router):
        ip("neigh", "replace", router, "lladdr", "02:00:00:00:00:01", "dev", "w0",
           "nud", "permanent")

    def allowed_after(change):
        proxy._sign_in = None
        proxy.begin_sign_in()
        assert proxy._network_dns_allowed()
        change()
        allowed = proxy._network_dns_allowed()
        proxy.end_sign_in(signin.STOPPED)
        return allowed

    ip("-4", "route", "flush", "default")
    ip("-6", "route", "flush", "default")
    join("2001:db8:1::4/64", "fe80::1")
    assert not allowed_after(lambda: join("2001:db8:2::4/64", "fe80::1"))
    assert dns_rules.public_only("a.example", ("2001:db8:2::5", "2001:db8:3::5")) == ("2001:db8:3::5",)

    join("192.0.2.4/24", "192.0.2.1")
    assert allowed_after(lambda: show_router("192.0.2.1")), "a late router ended the sign-in"
    ip("neigh", "flush", "all", "nud", "permanent")
    assert not allowed_after(lambda: join("198.51.100.4/24", "198.51.100.1"))
    show_router("192.0.2.1")
    assert not allowed_after(lambda: join("192.0.2.4/24", "192.0.2.1"))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, XDG_STATE_HOME=home, XDG_CONFIG_HOME=home,
                   GSETTINGS_BACKEND="keyfile", GIO_USE_NETWORK_MONITOR="netlink")
        namespace = os.stat("/proc/self/ns/net").st_ino
        subprocess.run(["unshare", "-Urn", sys.executable, "-c",
                        f"from transitions import run; run({namespace})"],
                       cwd=Path(__file__).resolve().parent, env=env, check=True, timeout=40)

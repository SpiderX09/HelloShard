"""Replay what real networks did to HelloShard, without touching the desktop's.

Run python3 tests/network_replay.py [src] on Linux with iproute2, openssl,
PyGObject and unprivileged network namespaces. `src` can be another copy of the
code, such as that of an older version. Each replay has namespaces of its own,
one for this computer and one for its routers, joined by virtual cables.
"""
from __future__ import annotations

import base64
import collections
import os
import queue
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src"
RESOLVER, RESOLVER6 = "9.9.9.10", "2620:fe::10"
HOME, PHONE = "02:00:00:00:00:01", "02:00:00:00:00:02"
# The home router is reached by cable and by Wi-Fi, a phone's hotspot apart.
# Name: router's MAC, IPv4 network, its IPv6 address, our IPv6 address, metric.
LINKS = {
    "cable": (HOME, "192.168.1", 6, "fe80::1", "2001:db8:1::6", 100),
    "wifi": (HOME, "192.168.1", 7, "fe80::1", "2001:db8:1::7", 600),
    "phone": (PHONE, "172.20.10", 2, "fe80::3", "2001:db8:2::2", 600),
}


def lookups():
    """The parts that look names up: (dns, dns_state, routes)."""
    from helloshard import dns
    try:
        from helloshard import dns_state, routes
    except ImportError:             # an older version, with all of it in dns.py
        return dns, dns, dns
    return dns, dns_state, routes


def ip(*args):
    subprocess.run(["ip", *map(str, args)], check=True, timeout=5)


# ── The other side ───────────────────────────────────────────────────────────
def routers(links):
    """Answer for the routers, and for a secure DNS server behind them. With
    "whole" among the links, connections to it work over each of them: the home
    router joins its cable and Wi-Fi, and knows the way back for IPv6."""
    whole = "whole" in links
    links = [link for link in links if link != "whole"]
    sys.stdin.readline()                        # the cables are there now
    ip("link", "set", "lo", "up")
    ip("addr", "add", f"{RESOLVER}/32", "dev", "lo")
    ip("-6", "addr", "add", f"{RESOLVER6}/128", "dev", "lo", "nodad")
    if whole:
        ip("link", "add", "home", "address", HOME, "type", "bridge")
        ip("link", "set", "home", "up")
    for link in links:
        mac, network, _own, router6, own6, _metric = LINKS[link]
        ip("link", "set", f"{link}1", "up")
        port = f"{link}1"
        if whole and mac == HOME:
            ip("link", "set", port, "master", "home")
            port = "home"
        ip("addr", "replace", f"{network}.1/24", "dev", port)
        ip("-6", "addr", "replace", f"{router6}/64", "dev", port, "nodad")
        if whole:
            ip("-6", "route", "add", f"{own6}/128", "dev", port)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("cert.pem", "key.pem")
    context.set_alpn_protocols(["http/1.1"])
    server = socket.create_server(("::", 443), family=socket.AF_INET6, backlog=200,
                                  dualstack_ipv6=True)
    print("ready", flush=True)
    while True:
        threading.Thread(target=answer, args=(context, server.accept()[0]), daemon=True).start()


def answer(context, client):
    try:
        client = context.wrap_socket(client, server_side=True)
        lines = client.makefile("rb")
        while request := lines.readline():
            while lines.readline() not in (b"\r\n", b""):
                pass
            query = base64.urlsafe_b64decode(request.split(b"dns=")[1].split()[0] + b"==")
            time.sleep(0.08)
            reply = (query[:2] + b"\x81\x80" + query[4:6] + b"\0\1\0\0\0\0" + query[12:]
                     + b"\xc0\x0c\0\1\0\1\0\0\0\x1e\0\4" + socket.inet_aton("93.184.216.34"))
            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                           b"Content-Length: %d\r\n\r\n" % len(reply) + reply)
    except (OSError, IndexError):
        pass


# ── This computer ────────────────────────────────────────────────────────────
class Computer:
    def __init__(self, links, changed=lambda: None, whole=False):
        self.changed = changed
        self.routers = subprocess.Popen(
            ["unshare", "-n", "--kill-child", sys.executable, __file__, "--routers", *links,
             *(["whole"] if whole else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        time.sleep(0.5)                         # until it has its namespace
        ip("link", "set", "lo", "up")
        for link in links:
            ip("link", "add", f"{link}0", "type", "veth", "peer", "name", f"{link}1",
               "address", LINKS[link][0], "netns", self.routers.pid)
        self.routers.stdin.write("go\n")
        self.routers.stdin.flush()
        assert self.routers.stdout.readline() == "ready\n"

    def up(self, link):
        ip("link", "set", f"{link}0", "up")
        self.changed()

    def down(self, link):
        ip("addr", "flush", "dev", f"{link}0")
        self.changed()
        ip("link", "set", f"{link}0", "down")
        self.changed()

    def ipv4(self, link):
        _mac, network, own, _router6, _own6, metric = LINKS[link]
        ip("addr", "add", f"{network}.{own}/24", "dev", f"{link}0")
        ip("route", "add", "default", "via", f"{network}.1", "dev", f"{link}0", "metric", metric)
        self.changed()

    def ipv6(self, link):
        _mac, _network, _own, router6, own6, metric = LINKS[link]
        ip("-6", "addr", "add", f"{own6}/64", "dev", f"{link}0", "nodad")
        ip("-6", "route", "add", "default", "via", router6, "dev", f"{link}0", "metric", metric)
        self.changed()

    def talk(self, link):
        """Send something, so that the router's hardware address is known."""
        _mac, network, own, *_rest = LINKS[link]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((f"{network}.{own}", 0))
            sock.sendto(b"x", (f"{network}.1", 9))
        time.sleep(0.3)
        self.changed()


def counting():
    """Copy diagnostics counts real changes of network, and only those."""
    from helloshard import server
    app = None

    def changed():
        if app is not None:
            app.network_changed()
            app.network_changed()               # the desktop repeats itself

    computer = Computer(("cable", "wifi", "phone"), changed)
    up, down, ipv4, ipv6, talk = (computer.up, computer.down, computer.ipv4, computer.ipv6,
                                  computer.talk)
    for step in (up, ipv4, ipv6, talk):
        step("cable")
    app = server.ProxyServer()
    for name, expected, steps in (
        ("sleep, IPv6 back first", 0, [(down, "cable"), (up, "cable"), (ipv6, "cable"),
                                       (ipv4, "cable"), (talk, "cable")]),
        ("sleep, IPv4 back first", 0, [(down, "cable"), (up, "cable"), (ipv4, "cable"),
                                       (ipv6, "cable"), (talk, "cable")]),
        ("cable to Wi-Fi", 0, [(up, "wifi"), (down, "cable"), (ipv4, "wifi"), (ipv6, "wifi"),
                               (talk, "wifi")]),
        ("Wi-Fi to hotspot", 1, [(down, "wifi"), (up, "phone"), (ipv4, "phone"),
                                 (ipv6, "phone"), (talk, "phone")]),
        ("hotspot to cable", 1, [(up, "cable"), (ipv4, "cable"), (down, "phone"),
                                 (ipv6, "cable"), (talk, "cable")]),
        ("cable to hotspot", 1, [(up, "phone"), (ipv4, "phone"), (ipv6, "phone"),
                                 (talk, "phone"), (down, "cable"), (talk, "phone")]),
    ):
        before = app.health()["changes"]
        for step, link in steps:
            step(link)
        counted = app.health()["changes"] - before
        assert counted == expected, f"{name}: counted {counted} changes, not {expected}"


# ── Lookups during a switch ──────────────────────────────────────────────────
def switching():
    """The switches of 2026-12-26, with their timing: no lookup may fail because
    of them. Uses real routes, TLS and the desktop's own signals."""
    from gi.repository import Gio, GLib
    from helloshard import doh, problems, server
    dns, dns_state, ways = lookups()

    doh._doh_ssl_ctx.load_verify_locations("cert.pem")
    computer = Computer(("cable", "phone"))
    up, down, ipv4, ipv6 = computer.up, computer.down, computer.ipv4, computer.ipv6
    routes = [0]                    # goes up whenever the way out changes
    dns_silent_until = [0.0]
    system_lookup = socket.getaddrinfo

    def getaddrinfo(host, port, *args, **kwargs):
        """Ubuntu's own DNS: a question lost with its network is asked again
        after five seconds."""
        if host != "resolver.test":
            return system_lookup(host, port, *args, **kwargs)
        time.sleep(max(0.0, dns_silent_until[0] - time.monotonic()))
        end = time.monotonic() + 20
        while time.monotonic() < end:
            asked_on = routes[0]
            if ways.offline():
                break
            time.sleep(0.04)
            if asked_on == routes[0]:
                return [found for address in (RESOLVER, RESOLVER6)
                        for found in system_lookup(address, port, *args, **kwargs)]
            time.sleep(5)
        raise socket.gaierror(socket.EAI_AGAIN, "no answer")

    socket.getaddrinfo = getaddrinfo
    for step in (up, ipv4, ipv6):
        step("cable")
    app = server.ProxyServer()

    def signal(*_args):
        dns_state.clear_caches()
        app.network_changed()

    monitor = Gio.NetworkMonitor.get_default()
    monitor.connect("network-changed", signal)
    results, slowest, stop = collections.Counter(), [0.0], threading.Event()
    failures = []                   # (when, kind)

    def client(number):
        count = 0
        while not stop.is_set():
            count += 1
            began = time.monotonic()
            try:
                dns.resolve_doh(f"n{number}-{count}.example.com", True, queue.Queue(),
                                custom_doh_url="https://resolver.test/x")
                results["ok"] += 1
                slowest[0] = max(slowest[0], time.monotonic() - began)
            except OSError as exc:
                kind = problems.of(exc)
                results[kind] += 1
                if kind != "no network":
                    failures.append((round(began - start, 1), kind))
            time.sleep(0.15)

    def wait(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            GLib.MainContext.default().iteration(False)
            time.sleep(0.005)

    def lose(link):
        routes[0] += 1
        down(link)

    def connect(link):
        routes[0] += 1
        ipv4(link)

    clients = [threading.Thread(target=client, args=(n,), daemon=True) for n in range(12)]
    start = time.monotonic()
    for thread in clients:
        thread.start()
    wait(1)
    # Cable to hotspot, which drops once, and gets IPv6 later.
    up("phone"), connect("phone"), wait(0.5), lose("phone"), wait(0.7)
    lose("cable"), wait(0.1), up("phone"), connect("phone"), wait(1.2), ipv6("phone"), wait(3)
    # Back to the cable, where the router's DNS is silent for nine seconds. The
    # desktop's last signal comes just before lookups that waited would be done.
    up("cable"), connect("cable"), wait(1)
    dns_silent_until[0] = time.monotonic() + 9.8
    lose("phone"), wait(0.5), ipv6("cable"), wait(9.1), signal(), wait(2)
    # Sleep, with IPv6 back before IPv4.
    lose("cable"), wait(1.5), up("cable"), ipv6("cable"), wait(1.7), connect("cable"), wait(3)
    stop.set()
    for thread in clients:
        thread.join(12)
    print(f"  lookups: {dict(results)}, slowest {slowest[0]:.1f} s")
    assert not failures, f"lookups failed during a switch: {failures[:10]}"
    assert slowest[0] < 6, "lookups waited for a network that was gone"
    assert results["ok"] > 200, "too few lookups to tell"


# ── A better network comes back while the old one stays connected ────────────
class Tunnel:
    """An app's connection to a site through HelloShard."""

    def __init__(self, port, address):
        plain = socket.create_connection(("127.0.0.1", port), timeout=5)
        plain.sendall(f"CONNECT {address}:443 HTTP/1.1\r\nHost: {address}:443\r\n\r\n".encode())
        assert b" 200 " in plain.recv(1000), f"no connection to {address}"
        self.sock = ssl.create_default_context(cafile="cert.pem").wrap_socket(
            plain, server_hostname="resolver.test")
        assert self.works()

    def works(self):
        question = base64.urlsafe_b64encode(b"\0\1\1\0\0\1" + bytes(6) + b"\1a\0\0\1\0\1")
        try:
            self.sock.sendall(b"GET /x?dns=" + question + b" HTTP/1.1\r\n\r\n")
            return b" 200 OK" in self.sock.recv(4000)
        except OSError:
            return False

    def ended(self):
        self.sock.settimeout(2)
        try:
            return self.sock.recv(1) == b""
        except TimeoutError:
            return False
        except OSError:
            return True


def returning():
    """The switch of 2026-12-30: back on the cable, with the phone still there,
    a download sent its packets into the cable with the phone's address and
    waited two minutes for answers that could not come."""
    from helloshard import server

    server.proxy_enable = lambda *_args, **_kwargs: None
    server.proxy_restore = lambda *_args, **_kwargs: "restored"
    computer = Computer(("cable", "wifi", "phone"), whole=True)
    app = server.ProxyServer()
    app.start(0, 2, True)

    def arrive(link, *steps):
        for step in (computer.up, *steps):
            step(link)
        time.sleep(0.5)
        app.network_changed()
        app.network_changed()                   # the desktop repeats itself

    def ended():
        return app.health()["ended"]

    ipv4, ipv6 = computer.ipv4, computer.ipv6
    arrive("phone", ipv4, ipv6)
    old, old6 = Tunnel(app.port, RESOLVER), Tunnel(app.port, f"[{RESOLVER6}]")
    arrive("cable", ipv4)
    assert old.ended(), "a connection over the phone waits although the cable took over"
    assert old6.works(), "IPv6 still goes over the phone, and must go on"
    assert ended() == 1, f"counted {ended()} connections, not 1"
    arrive("cable", ipv6)
    assert old6.ended(), "an IPv6 connection over the phone waits although the cable took over"
    assert ended() == 2, f"counted {ended()} connections, not 2"
    assert Tunnel(app.port, RESOLVER).works()

    # The same router by cable and by Wi-Fi: what runs over one goes on.
    computer.down("phone"), computer.down("cable")
    arrive("wifi", ipv4, ipv6)
    before = ended()
    old, old6 = Tunnel(app.port, RESOLVER), Tunnel(app.port, f"[{RESOLVER6}]")
    arrive("cable", ipv4, ipv6)
    assert old.works() and old6.works(), "a cable to the same router ended what still worked"
    assert ended() == before

    # Rules that keep each address on its own network: the hotspot goes on.
    computer.down("wifi"), computer.down("cable")
    arrive("phone", ipv4)
    before = ended()
    ruled = Tunnel(app.port, RESOLVER)
    ip("route", "add", "default", "via", "172.20.10.1", "dev", "phone0", "table", 7)
    ip("rule", "add", "from", "172.20.10.2", "lookup", 7)
    arrive("cable", ipv4)
    assert ruled.works() and ended() == before, "routing rules were not followed"
    ip("rule", "del", "from", "172.20.10.2", "lookup", 7)
    app.network_changed()
    assert ruled.ended(), "without the rule, the connection waits"

    # A VPN that takes everything, with an address that no network goes with.
    ipv6("cable")
    old, old6 = Tunnel(app.port, RESOLVER), Tunnel(app.port, f"[{RESOLVER6}]")
    ip("link", "add", "vpn0", "type", "dummy"), ip("link", "set", "vpn0", "up")
    ip("addr", "add", "10.8.0.2/32", "dev", "vpn0")
    ip("route", "add", "default", "dev", "vpn0", "metric", 50)
    app.network_changed()
    assert old.ended(), "a connection from before the VPN waits although the VPN took over"
    assert old6.works(), "the VPN does not take IPv6, which must go on"
    print("  old connections end when another network takes over, and go on at the same router")


# ── Lookups while the network keeps changing ─────────────────────────────────
def flapping():
    """Lookups cut short must end, not pile up as threads and open files."""
    from helloshard import doh
    dns, dns_state, ways = lookups()

    computer = Computer(("cable",))
    computer.up("cable")
    ip("link", "set", "cable0", "arp", "off")       # nobody there will answer
    ip("addr", "add", "10.9.9.1/24", "dev", "cable0")
    ways.offline = lambda: False
    silent = socket.create_server(("127.0.0.1", 0), backlog=4096)
    port = silent.getsockname()[1]
    system_lookup = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host == "resolver.test":
            time.sleep(10)
            raise socket.gaierror(socket.EAI_AGAIN, "no answer")
        return system_lookup(host, *args, **kwargs)

    socket.getaddrinfo = getaddrinfo
    for name, host in (("the server is silent", "127.0.0.1"),
                       ("connecting gets no answer", "10.9.9.9"),
                       ("finding the server hangs", "resolver.test")):
        url = f"https://{host}:{port}/x"
        dns_state.clear_caches()
        getattr(doh, "_verified", {}).clear()       # not in older versions
        before, stop = threading.active_count(), time.monotonic() + 5

        def client(number):
            count = 0
            while time.monotonic() < stop:
                count += 1
                try:
                    dns.resolve_doh(f"n{number}-{count}.example.com", True, queue.Queue(),
                                    custom_doh_url=url)
                except OSError:
                    time.sleep(0.05)

        for number in range(100):
            threading.Thread(target=client, args=(number,), daemon=True).start()
        threads = files = 0
        change = time.monotonic() + 0.5
        while time.monotonic() < stop:
            if time.monotonic() >= change:
                dns_state.clear_caches()
                change += 0.5
            threads = max(threads, threading.active_count() - before - 100)
            files = max(files, len(os.listdir("/proc/self/fd")))
            time.sleep(0.02)
        print(f"  {name}: at most {threads} lookup threads, {files} open files")
        # Every client can have a lookup that starts and one that ends.
        assert threads <= 320 and files <= 260, f"lookups pile up when {name}"
        dns_state.clear_caches()
        end = time.monotonic() + 15
        while threading.active_count() > before + 1 and time.monotonic() < end:
            time.sleep(0.05)


REPLAYS = {"counting": counting, "switching": switching, "returning": returning,
           "flapping": flapping}


def main(source):
    with tempfile.TemporaryDirectory(prefix="helloshard-replay-") as folder:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-keyout", "key.pem", "-out", "cert.pem", "-days", "2", "-subj",
             "/CN=test", "-addext", f"subjectAltName=IP:{RESOLVER},DNS:resolver.test"],
            cwd=folder, check=True, capture_output=True)
        environment = {**os.environ, "HOME": folder, "XDG_CONFIG_HOME": folder,
                       "XDG_STATE_HOME": folder, "GSETTINGS_BACKEND": "memory",
                       "GIO_USE_NETWORK_MONITOR": "netlink", "PYTHONUNBUFFERED": "1",
                       "HELLOSHARD_PARENT_NETNS": str(os.stat("/proc/self/ns/net").st_ino)}
        # Each takes up to half a minute, mostly waiting, so all run at once.
        # A process namespace ends the routers along with the replay.
        running = {name: subprocess.Popen(
            ["timeout", "-k", "3", "80", "unshare", "-Urnpf", "--mount-proc", "--kill-child",
             sys.executable, os.path.abspath(__file__), "--replay", name, source],
            cwd=folder, env=environment, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for name in REPLAYS}
        failed = False
        for name, process in running.items():
            output, _none = process.communicate()
            failed |= process.returncode != 0
            print(f"{name}: {'FAILED' if process.returncode else 'passed'}\n{output}", end="")
    return int(failed)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--routers"]:
        routers(sys.argv[2:])
    elif sys.argv[1:2] == ["--replay"]:
        if str(os.stat("/proc/self/ns/net").st_ino) == os.environ["HELLOSHARD_PARENT_NETNS"]:
            sys.exit("Refusing to change routes outside the test namespace")
        sys.path.insert(0, sys.argv[3])
        REPLAYS[sys.argv[2]]()
        sys.stdout.flush()
        os._exit(0)         # some lookups may still be waiting
    else:
        sys.exit(main(os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else SOURCE)))

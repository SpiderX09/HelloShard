"""The per-site memory behind the Automatic method."""
from __future__ import annotations

import errno
import socket
import json
import sys
import time

import pytest

from helloshard import learned, networks, shaping


def test_only_sites_that_need_another_method_are_kept(tmp_path):
    memory = learned.Learned(tmp_path / "m.json")
    assert memory.worked("a.org", shaping.SPLIT_NAME, 2) is False
    assert len(memory) == 0 and not (tmp_path / "m.json").exists()
    assert memory.worked("A.org", shaping.RECORDS, 2) is True
    assert memory.get("a.org") == (shaping.RECORDS, 0)
    assert memory.worked("a.org", shaping.RECORDS, 5) is False
    # Back to the first method: the record goes.
    assert memory.worked("a.org", shaping.SPLIT_NAME, 2) is True
    assert len(memory) == 0


def test_the_remembered_method_is_tried_first(tmp_path):
    memory = learned.Learned(tmp_path / "m.json")
    assert memory.order("a.org", 2) == [(m, 2) for m in learned.ORDER]
    memory.worked("a.org", shaping.PIECES, 1)
    order = memory.order("a.org", 2)
    assert order[0] == (shaping.PIECES, 1)
    assert (shaping.PIECES, 2) in order and len(order) == len(learned.ORDER) + 1
    memory.worked("b.org", shaping.RECORDS, 1)
    order = memory.order("b.org", 3)
    assert order[0] == (shaping.RECORDS, 3) and len(order) == len(learned.ORDER)


def test_kept_between_runs_and_forgotten_on_request(tmp_path):
    path = tmp_path / "m.json"
    memory = learned.Learned(path)
    changes = []
    memory.listen(lambda: changes.append(1))
    memory.worked("a.org", shaping.RECORDS_PIECES, 4)
    assert learned.Learned(path).get("a.org") == (shaping.RECORDS_PIECES, 4)
    memory.forget_all()
    assert len(memory) == 0 and not path.exists() and changes == [1, 1]
    assert learned.Learned(path).get("a.org") is None


def test_a_damaged_file_is_ignored(tmp_path):
    path = tmp_path / "m.json"
    for text in ("nonsense", "[]", '{"version": 1, "sites": []}',
                 '{"version": 9, "sites": {"a.org": [2, 0]}}'):
        path.write_text(text)
        assert len(learned.Learned(path)) == 0
    path.write_text(json.dumps({"version": 1, "sites": {
        "good.org": [2, 0], "bad.org": [7, 0], "worse.org": "x", "big.org": [0, 9999]}}))
    assert len(learned.Learned(path)) == 1


def test_the_oldest_sites_make_room(tmp_path, monkeypatch):
    monkeypatch.setattr(learned, "MAX_SITES", 3)
    memory = learned.Learned(tmp_path / "m.json")
    for name in "abcd":
        memory.worked(f"{name}.org", shaping.RECORDS, 2)
    assert memory.get("a.org") is None and memory.get("d.org") is not None


def test_each_network_has_its_own_memory(tmp_path):
    here = ["aa:bb:cc:dd:ee:01"]
    path = tmp_path / "m.json"
    memory = learned.Learned(path, lambda: here[0])
    memory.worked("a.org", shaping.RECORDS, 2)
    here[0] = "aa:bb:cc:dd:ee:02"
    assert memory.get("a.org") is None
    memory.worked("a.org", shaping.PIECES, 2)
    here[0] = "aa:bb:cc:dd:ee:01"
    again = learned.Learned(path, lambda: here[0])
    assert again.get("a.org") == (shaping.RECORDS, 0) and len(again) == 1
    assert "aa:bb" not in path.read_text()      # networks are not named in the file


def test_a_method_not_used_for_a_month_is_dropped(tmp_path):
    path = tmp_path / "m.json"
    memory = learned.Learned(path)
    memory.worked("a.org", shaping.RECORDS, 2)
    stored = json.loads(path.read_text())
    day = 86400
    # In use: the date moves on, at most once a day.
    stored["sites"][0][4] -= 2 * day
    path.write_text(json.dumps(stored))
    assert learned.Learned(path).worked("a.org", shaping.RECORDS, 2) is False
    assert time.time() - json.loads(path.read_text())["sites"][0][4] < day
    stored["sites"][0][4] -= 40 * day
    path.write_text(json.dumps(stored))
    assert learned.Learned(path).get("a.org") is None


def test_sites_learned_before_networks_were_told_apart_still_count(tmp_path):
    path = tmp_path / "m.json"
    path.write_text('{"version": 1, "sites": {"a.org": [2, 0], "b.org": [2, 0]}}')
    memory = learned.Learned(path, lambda: "router")
    assert memory.get("a.org") == (shaping.RECORDS, 0)
    memory.worked("a.org", shaping.PIECES, 3)
    assert memory.get("a.org") == (shaping.PIECES, 3) and len(memory) == 2
    memory.worked("b.org", shaping.SPLIT_NAME, 3)
    assert memory.get("b.org") is None


def test_a_new_address_starts_with_what_works_for_its_siblings(tmp_path):
    memory = learned.Learned(tmp_path / "m.json", lambda: "router")
    memory.worked("www.example.org", shaping.PIECES, 1)
    memory.worked("www.shop.co.uk", shaping.RECORDS, 2)
    assert memory.order("img.Example.org", 2)[0] == (shaping.PIECES, 1)
    assert memory.order("cdn.shop.co.uk", 2)[0] == (shaping.RECORDS, 2)
    # Nothing in common with them, and one odd site says nothing of a network.
    for other in ("example.net", "bank.co.uk", "10.0.0.1", "::1", "nas"):
        order = memory.order(other, 2)
        assert order == [(m, 2) for m in learned.ORDER]
    # Right guesses are not written down, so the file does not grow.
    assert memory.worked("img.example.org", shaping.PIECES, 1) is False and len(memory) == 2


def test_a_new_site_starts_with_what_works_on_this_network(tmp_path):
    here = ["home"]
    memory = learned.Learned(tmp_path / "m.json", lambda: here[0])
    memory.worked("a.org", shaping.RECORDS, 2)
    memory.worked("img.a.org", shaping.PIECES, 2)
    memory.worked("cdn.a.org", shaping.RECORDS, 2)
    assert memory.order("new.net", 2)[0][0] == shaping.SPLIT_NAME   # all one site
    memory.worked("b.org", shaping.RECORDS, 2)
    assert memory.order("new.net", 2)[0][0] == shaping.RECORDS
    here[0] = "cafe"
    assert memory.order("new.net", 2)[0][0] == shaping.SPLIT_NAME
    here[0] = "home"
    # Where the guess is wrong, that is remembered, and too many end it.
    assert memory.worked("c.net", shaping.SPLIT_NAME, 2) is True
    assert memory.order("c.net", 2)[0][0] == shaping.SPLIT_NAME
    memory.worked("d.net", shaping.SPLIT_NAME, 2)
    assert memory.order("new.net", 2)[0][0] == shaping.SPLIT_NAME


ROUTES = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
wlan0 00000000 0101A8C0 0003 0 0 600 00000000 0 0 0
wlan0 0001A8C0 00000000 0001 0 0 600 00FFFFFF 0 0 0
"""
ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.7      0x1         0x2         aa:aa:aa:aa:aa:aa     *        wlan0
192.168.1.1      0x1         0x2         bb:bb:bb:bb:bb:bb     *        wlan0
"""


@pytest.mark.skipif(sys.byteorder != "little", reason="sample from a little-endian computer")
def test_a_network_is_known_by_its_router(tmp_path, monkeypatch):
    monkeypatch.setattr(networks, "_PROC", tmp_path)
    assert networks.current() == ""
    (tmp_path / "route").write_text(ROUTES)
    (tmp_path / "arp").write_text(ARP)
    assert networks.current() == "bb:bb:bb:bb:bb:bb"
    (tmp_path / "arp").write_text(ARP.replace("bb:bb:bb:bb:bb:bb", "00:00:00:00:00:00"))
    assert networks.current() == ""
    vpn = "tun0 00000000 00000000 0001 0 0 50 00000000 0 0 0\n"
    (tmp_path / "route").write_text(ROUTES + vpn)
    assert networks.current() == "tun0"


def test_busy_pages_do_not_search_the_whole_memory_each_time(tmp_path, monkeypatch):
    memory = learned.Learned(tmp_path / "m.json", lambda: "home")
    for i in range(20):
        memory.worked(f"site{i}.org", shaping.RECORDS, 0)
    searches = []
    search = memory._search
    monkeypatch.setattr(memory, "_search", lambda *a: searches.append(a) or search(*a))
    for _ in range(50):             # known, and new ones of one family
        memory.order("site3.org", 1)
        memory.worked("site3.org", shaping.RECORDS, 0)
        assert memory.order("www.new.org", 1)[0][0] == shaping.RECORDS
    assert len(searches) <= 2


def test_a_guess_follows_what_was_learned_since(tmp_path):
    where = ["home"]
    memory = learned.Learned(tmp_path / "m.json", lambda: where[0])
    assert memory.order("a.new.org", 1)[0][0] == shaping.SPLIT_NAME
    memory.worked("b.new.org", shaping.RECORDS, 0)
    assert memory.order("a.new.org", 1)[0][0] == shaping.RECORDS
    memory.worked("c.new.org", shaping.PIECES, 1)
    assert memory.order("a.new.org", 1)[0] == (shaping.PIECES, 1)
    # The sibling used last counts.
    memory.worked("b.new.org", shaping.RECORDS, 0)
    assert memory.order("a.new.org", 1)[0][0] == shaping.RECORDS
    where[0] = "work"
    assert memory.order("a.new.org", 1)[0][0] == shaping.SPLIT_NAME
    where[0] = "home"
    memory.forget_all()
    assert memory.order("a.new.org", 1)[0][0] == shaping.SPLIT_NAME


def test_the_network_is_not_read_for_every_connection(monkeypatch):
    names = ["one", "two", "three"]
    reads = []
    monkeypatch.setattr(networks, "_read", lambda: reads.append(1) or names[len(reads) - 1])
    clock = [100.0]
    monkeypatch.setattr(networks.time, "clock_gettime", lambda clock_id: clock[0])
    assert networks.current() == "one"
    assert [networks.recent() for _ in range(5)] == ["one"] * 5
    assert networks.current() == "two"          # the desktop said it changed
    assert networks.recent() == "two"
    clock[0] += 1.1
    assert networks.recent() == "three" and len(reads) == 3


def test_an_unknown_network_has_no_name_even_after_a_known_one(tmp_path):
    where = [""]
    memory = learned.Learned(tmp_path / "m.json", lambda: where[0])
    assert memory._here() == ""
    where[0] = "home"
    home = memory._here()
    where[0] = ""
    assert memory._here() == "" and home
    where[0] = "home"
    assert memory._here() == home


@pytest.mark.parametrize("transition", ["switch", "return", "wake", "forget"])
def test_delayed_results_cannot_change_new_session(tmp_path, monkeypatch, transition):
    location, offset = ["home"], [0]
    monkeypatch.setattr(networks, "suspended_seconds", lambda: offset[0])
    memory = learned.Learned(tmp_path / "m.json", lambda: location[0])
    old = memory.snapshot()
    if transition == "switch":
        location[0] = "work"
    elif transition == "return":
        memory.forget_failures()     # a reconnect can use the same router
    elif transition == "wake":
        offset[0] = 30
    else:
        memory.forget_all()
    assert not memory.current(old)
    assert memory.worked("a.org", shaping.RECORDS, 2, old) is None
    assert memory.get("a.org") is None and not memory.path.exists()
    assert memory.rejected("a.org", shaping.SPLIT_NAME, 2, old) is None
    assert memory.order("a.org", 2)[0][0] == shaping.SPLIT_NAME
    memory.failed("a.org", old)
    assert not memory.failed_lately("a.org")
    assert memory.worked("a.org", shaping.RECORDS, 2, memory.snapshot())


@pytest.mark.parametrize("wake", [True, False])
def test_previous_failures_do_not_shorten_first_attempt_after_transition(tmp_path, monkeypatch, wake):
    location, offset = ["home"], [0]
    monkeypatch.setattr(networks, "suspended_seconds", lambda: offset[0])
    memory = learned.Learned(tmp_path / "m.json", lambda: location[0])
    memory.failed("slow.test")
    memory.rejected("fast.test", shaping.SPLIT_NAME, 2)
    assert memory.failed_lately("slow.test")
    assert memory.order("fast.test", 2)[0][0] != shaping.SPLIT_NAME
    if wake:
        offset[0] = 30
    else:
        location[0] = "work"
    assert not memory.failed_lately("slow.test")
    assert memory.order("fast.test", 2)[0][0] == shaping.SPLIT_NAME


def test_the_link_tells_unnamed_networks_apart(tmp_path, monkeypatch):
    monkeypatch.setattr(networks, "_PROC", tmp_path)
    own = {socket.AF_INET: "192.0.2.4", socket.AF_INET6: "2001:db8:0:1::5"}
    monkeypatch.setattr(networks, "_own_address", lambda family, towards: own[family])
    assert networks.link() == ""
    zero = "0" * 32
    prefix = "20010db8000000010000000000000000"
    router = "fe800000000000000000000000000001"
    (tmp_path / "ipv6_route").write_text(
        f"{prefix} 40 {zero} 00 {zero} 00000064 1 0 00000001 wlan0\n"
        f"{zero} 00 {zero} 00 {router} 00000064 1 0 00000003 wlan0\n"
        f"{prefix[:-1]}5 80 {zero} 00 {zero} 00000000 1 0 80200001 wlan0\n"
        f"20010db8000000020000000000000000 40 {zero} 00 {router} 00000064 1 0 00000003 wlan0\n"
        f"{zero} 00 {zero} 00 {zero} ffffffff 1 0 00200200 lo\n")
    header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
    (tmp_path / "route").write_text(header)
    ipv6_only = networks.link()
    assert ipv6_only == f"wlan0 {router} 20010db800000001"
    own[socket.AF_INET6] = "2001:db8:0:1::99"       # a new privacy address
    assert networks.link() == ipv6_only
    own[socket.AF_INET6] = "2001:db8:0:9::99"
    assert networks.link() != ipv6_only
    assert list(map(str, networks.ipv6_neighbours())) == ["2001:db8:0:1::/64"]
    (tmp_path / "route").write_text(
        header + "wlan0 00000000 010200C0 0003 0 0 600 00000000 0 0 0\n")
    assert networks.link() == "wlan0 010200C0 192.0.2.4"
    own[socket.AF_INET6] = "2001:db8:0:1::5"
    assert networks.links() == (networks.link(), ipv6_only)
    assert networks.current() == ""


_ROUTES = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
_NONE = "0" * 32


@pytest.mark.parametrize("what, address, leaves_by, expected", [
    ("still the hotspot", "172.20.10.2", "phone0", False),
    ("a hotspot, and now the cable", "172.20.10.2", "eth0", True),
    ("Wi-Fi and cable at one router", "192.168.1.7", "eth0", False),
    ("Wi-Fi, and now a VPN", "192.168.1.7", "tun0", True),
    ("an address that no network goes with", "10.8.0.2", "eth0", False),
    ("something on this computer", "192.168.1.7", "", False),
    ("no way out for the moment", "172.20.10.2", None, False),
    ("IPv6 of a hotspot, and now the cable", "2001:db8:2::2", "eth0", True),
    ("IPv6 Wi-Fi and cable at one router", "2001:db8:1::7", "eth0", False),
    ("a single IPv6 address, still there", "2001:db8:7::7", "wlan0", False),
    ("a single IPv6 address, and now the cable", "2001:db8:7::7", "eth0", True),
])
def test_a_connection_is_left_behind_when_another_network_takes_over(
        what, address, leaves_by, expected, monkeypatch, tmp_path):
    def way_out(own, _peer):
        assert own == address
        if leaves_by is None:
            raise OSError(errno.ENETUNREACH, "Network is unreachable")
        return leaves_by

    monkeypatch.setattr(networks, "_way_out", way_out)
    monkeypatch.setattr(networks, "_PROC", tmp_path)
    (tmp_path / "route").write_text(
        _ROUTES + "eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n"
        "phone0 00000000 010A14AC 0003 0 0 600 00000000 0 0 0\n"
        "eth0 0001A8C0 00000000 0001 0 0 100 00FFFFFF 0 0 0\n"
        "wlan0 0001A8C0 00000000 0001 0 0 600 00FFFFFF 0 0 0\n"
        "phone0 000A14AC 00000000 0001 0 0 600 F0FFFFFF 0 0 0\n")
    (tmp_path / "ipv6_route").write_text("".join(
        f"{prefix} {length} {_NONE} 00 {_NONE} 00000000 1 0 {flags} {interface}\n"
        for prefix, length, flags, interface in (
            ("20010db8000100000000000000000000", "40", "00000001", "eth0"),
            ("20010db8000100000000000000000000", "40", "00000001", "wlan0"),
            ("20010db8000200000000000000000000", "40", "00000001", "phone0"),
            ("20010db8000700000000000000000007", "80", "80200001", "wlan0"))))
    site = "2606:4700::1" if ":" in address else "93.184.216.34"
    assert networks.left_behind(address, site) is expected, what


def test_unreadable_routes_end_no_connection(monkeypatch, tmp_path):
    monkeypatch.setattr(networks, "_way_out", lambda *_args: "eth0")
    monkeypatch.setattr(networks, "_PROC", tmp_path)          # nothing there
    assert not networks.left_behind("172.20.10.2", "93.184.216.34")


def test_connections_within_this_computer_are_never_left_behind():
    assert not networks.left_behind("127.0.0.3", "127.0.0.1")

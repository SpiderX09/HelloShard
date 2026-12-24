"""The per-site memory behind the Automatic method."""
from __future__ import annotations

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

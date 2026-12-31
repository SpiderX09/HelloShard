"""With no network at all, a failed lookup says nothing about secure DNS."""
from __future__ import annotations

import queue
import socket

import pytest

from helloshard import dns, dns_rules, dns_secure, dns_state, events, problems, routes

CUSTOM = "https://dns.example/profile"


@pytest.fixture(autouse=True)
def unreachable(monkeypatch):
    def get(*_args, **_kwargs):
        raise OSError(101, "Network is unreachable")
    monkeypatch.setattr(dns_secure, "_fragmented_https_get", get)
    monkeypatch.setattr(routes, "family_usable", lambda _family: True)    # remembered
    dns_state.clear_caches()
    yield
    dns_state.clear_caches()


def lookup(**options):
    log = queue.Queue()
    before = dns_state.secure_dns_counts()
    with pytest.raises(OSError) as caught:
        dns.resolve_doh("site.example", True, log, **options)
    answered, failed = dns_state.secure_dns_counts()
    assert answered == before[0]
    return caught.value, failed - before[1], [entry[1] for entry in log.queue
                                              if entry[0] != "DEBUG"]


@pytest.mark.parametrize("url", [None, CUSTOM])
def test_no_network_is_not_held_against_secure_dns(monkeypatch, url):
    monkeypatch.setattr(routes, "offline", lambda: True)
    for _attempt in range(3):
        error, failed, _log = lookup(custom_doh_url=url)
        assert problems.of(error) == problems.NO_NETWORK and failed == 0
    assert dns_state.secure_dns_failures() == 0       # so the window does not warn
    event = events.failed("site.example", 443, error)
    assert events.shown(event) == ("WARNING", "site.example: no network connection")


@pytest.mark.parametrize("url", [None, CUSTOM])
def test_secure_dns_failing_on_a_working_network_still_counts(url):
    error, failed, _log = lookup(custom_doh_url=url)
    assert problems.of(error) == problems.SECURE_DNS and failed == 1
    assert dns_state.secure_dns_failures() == 1


def test_the_backup_is_not_announced_without_a_network(monkeypatch):
    def nothing(*_args, **_kwargs):
        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
    monkeypatch.setattr(routes, "offline", lambda: True)
    monkeypatch.setattr(dns, "_system_lookup", nothing)
    error, failed, log = lookup(allow_fallback=True)
    assert problems.of(error) == problems.NO_NETWORK and failed == 0 and log == []


def test_the_backup_still_knows_names_on_a_network_without_internet(monkeypatch):
    monkeypatch.setattr(routes, "offline", lambda: True)
    monkeypatch.setattr(dns, "_system_lookup", lambda _host: "192.0.2.9")
    monkeypatch.setattr(dns_rules, "public_only", lambda _host, ips, secure: ips)
    assert dns._resolve_name("wiki.example", True, queue.Queue(),
                             allow_fallback=True) == "192.0.2.9"


def test_a_network_that_returns_just_after_a_lookup_failed(monkeypatch):
    """Its failure says nothing about secure DNS, and the app gets its answer."""
    connected, tries = [False], []

    def lookup():
        tries.append(1)
        if len(tries) == 1:
            connected[0] = True         # before anyone asks why it failed
            raise dns._secure_dns_error("a.test")
        return "192.0.2.1"

    monkeypatch.setattr(routes, "offline", lambda: not connected[0])
    assert dns._shared("a.test", lookup) == "192.0.2.1" and len(tries) == 2


def test_a_lookup_without_a_network_is_not_repeated(monkeypatch):
    tries = []

    def lookup():
        tries.append(1)
        raise dns._no_network_error("a.test")

    monkeypatch.setattr(routes, "offline", lambda: True)
    with pytest.raises(OSError):
        dns._shared("a.test", lookup)
    assert len(tries) == 1

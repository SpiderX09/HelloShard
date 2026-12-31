"""Check privacy at the source, before formatting, copying or announcing Activity."""
import queue
import socket
import ssl

import pytest

from helloshard import dns_message, dns_secure, dns_state, events as activity, proxy


@pytest.mark.parametrize("suffix", ["/private-path?key=private-query", "?key=private-query"])
def test_http_activity_omits_path_and_query(monkeypatch, suffix):
    events = queue.Queue()
    requests = []
    monkeypatch.setattr(proxy, "handle_http", lambda client, method, url, *a, **kw: requests.append(url))
    url = "http://example.test:8080" + suffix
    client, peer = socket.socketpair()
    with client, peer:
        peer.sendall(f"GET {url} HTTP/1.1\r\nHost: example.test:8080\r\n\r\n".encode())
        proxy.handle_client(client, True, 2, events)
    assert requests == [url]
    event = events.get_nowait()
    assert "private-" not in event[1]
    assert activity.shown(event) == ("CONN", "example.test:8080 (HTTP)")


@pytest.mark.parametrize("reply", ["success", "negative", "http", "transport", "certificate"])
def test_custom_dns_activity_omits_profile(monkeypatch, reply):
    url = "https://resolver.test/private-path?key=private-query"
    events = queue.Queue()
    sent = []

    def request(host, path, **options):
        sent.append((host, path, options["endpoint"]))
        if reply == "transport":
            raise OSError(url)
        if reply == "certificate":
            raise ssl.SSLCertVerificationError(url)
        return (403 if reply == "http" else 200), bytes(12)

    answer = ((dns_message.NXDOMAIN, 30) if reply == "negative"
              else (dns_message.OK, ("192.0.2.2", 60)))
    monkeypatch.setattr(dns_secure, "_fragmented_https_get", request)
    monkeypatch.setattr(dns_message, "parse_response", lambda *args: answer)
    try:
        dns_secure.doh_lookup("example.test", "A", 1, events, custom_doh_url=url)
        assert sent[0][0] == "resolver.test" and sent[0][2] == url
        assert sent[0][1].startswith("/private-path?key=private-query&dns=")
        assert not events.empty()
        while not events.empty():
            assert "private-" not in events.get_nowait()[1]
    finally:
        dns_state.clear_caches()


def test_resolver_summary_only_shows_valid_authority():
    assert dns_secure.resolver_authority("https://resolver.test?key=private") == "resolver.test"
    assert dns_secure.resolver_authority("https://[::1]:8443/path") == "[::1]:8443"
    for value in ("https://user:pass@resolver.test/", "https://[", "https://"):
        assert dns_secure.resolver_authority(value) is None


def test_user_information_is_not_a_proxy_destination():
    assert proxy._http_target("http://user:pass@example.test/path") is None
    assert proxy._split_host_port("user:pass@example.test:443", 443) is None

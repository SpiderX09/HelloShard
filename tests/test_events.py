"""What Activity shows, word for word.

A change here is a change people see, and one to translate. Each message lists its normal text and
the site its menu is about; the detailed texts follow.
"""
from __future__ import annotations

import socket
import string

import pytest

from helloshard import events, i18n, problems, shaping

_FIELDS = dict(
    host="site.test", place="site.test", place_in_full="site.test:443", port=8881, fragment=2,
    doh="on", dns="Secure DNS", method="Name split", next="Record split", error="reason", tried=2, all=4,
    limit=256, count=1234, size=16, ip="192.0.2.1")

_SHOWN = {
    "started": (
        ("OK", "Started on port 8881 · Secure DNS"),
        None),
    "method": (
        ("INFO", "Method: Name split"),
        None),
    "custom_dns": (
        ("INFO", "Secure DNS uses only your custom resolver"),
        None),
    "proxy_replaced": (
        ("WARNING", "Your own proxy setting is paused until you turn HelloShard off. If your network needs it, sites will not open until then."),
        None),
    "stopped": (
        ("OK", "Stopped, and your proxy settings were restored"),
        None),
    "kept": (
        ("INFO", "Stopped. The proxy settings had been changed meanwhile, so they were left alone."),
        None),
    "crashed": (
        ("ERROR", "The proxy stopped unexpectedly"),
        None),
    "restored_after_crash": (
        ("INFO", "Your previous proxy settings were restored."),
        None),
    "recovered": (
        ("INFO", "HelloShard did not close properly last time. Your proxy settings were restored."),
        None),
    "recovery_kept": (
        ("INFO", "HelloShard did not close properly last time. The proxy settings had been changed since, so they were left alone."),
        None),
    "recovery_done": (
        ("INFO", "HelloShard did not close properly last time. Your proxy settings were already back to normal."),
        None),
    "recovery_failed": (
        ("WARNING", "Could not check for leftover proxy settings: reason"),
        None),
    "start_failed": (
        ("ERROR", "Could not start: reason"),
        None),
    "restore_failed": (
        ("ERROR", "Could not restore proxy settings: reason"),
        None),
    "login_entry_failed": (
        ("WARNING", "HelloShard could not add itself to the apps that start at login: reason"),
        None),
    "skip_list_failed": (
        ("WARNING", "Could not update the sites that skip HelloShard: reason"),
        None),
    "limit": (
        ("WARNING", "Connection limit (256) reached. New connections wait until others end."),
        None),
    "omitted": (
        ("INFO", "Too much activity to show. Older events left out: 1234"),
        None),
    "network_changed": (
        ("INFO", "The network changed. Connections ended from the previous one: 1234"),
        None),
    "sign_in": (
        ("INFO", "Signing in to this network. Its own DNS is used until secure DNS works."),
        None),
    "sign_in_over": (
        ("INFO", "Secure DNS is back on."),
        None),
    "sign_in_online": (
        ("INFO", "You are online. Secure DNS is back on."),
        None),
    "sign_in_too_long": (
        ("INFO", "The sign-in took too long. Secure DNS is back on."),
        None),
    "connect": (
        ("CONN", "site.test"),
        "site.test"),
    "request": (
        ("CONN", "site.test (HTTP)"),
        "site.test"),
    "split": (
        None,
        None),
    "skips": (
        ("INFO", "site.test: skips HelloShard, passed on unchanged"),
        "site.test"),
    "using": (
        None,
        "site.test"),
    "learned": (
        ("INFO", "site.test: Name split gets through, remembered for this site"),
        "site.test"),
    "retry": (
        ("WARNING", "site.test: Name split got no answer, trying Record split"),
        "site.test"),
    "retry_failed": (
        ("WARNING", "site.test: Name split failed, trying Record split"),
        "site.test"),
    "connection_retry": (
        ("WARNING", "site.test: retrying the connection"),
        "site.test"),
    "handshake_failed": (
        ("WARNING", "site.test: secure handshake failed"),
        "site.test"),
    "attempt_timeout": (
        ("ERROR", "site.test: time ran out during connection setup"),
        "site.test"),
    "attempts_failed": (
        ("ERROR", "site.test: secure connection failed after repeated attempts"),
        "site.test"),
    "not_secure": (
        ("WARNING", "site.test: Name split got a reply, but no secure connection. Another method comes first next time."),
        "site.test"),
    "never_secure": (
        ("WARNING", "site.test: no method leads to a secure connection"),
        "site.test"),
    "no_method": (
        ("ERROR", "site.test: no method gets through"),
        "site.test"),
    "no_time": (
        ("ERROR", "site.test: no answer in time, tried 2 of 4 methods"),
        "site.test"),
    "cut_off": (
        ("WARNING", "site.test: the connection stopped partway, after 16 KB"),
        "site.test"),
    "bad_port": (
        ("ERROR", "An app asked for an address with an invalid port"),
        None),
    "loop": (
        ("WARNING", "Refused a request to HelloShard’s own port"),
        None),
    "failed": (
        ("ERROR", "site.test: could not connect"),
        "site.test"),
    "failed_timeout": (
        ("ERROR", "site.test: no answer in time"),
        "site.test"),
    "failed_refused": (
        ("ERROR", "site.test: connection refused"),
        "site.test"),
    "failed_no_route": (
        ("ERROR", "site.test: your network has no route to it"),
        "site.test"),
    "failed_lookup": (
        ("ERROR", "site.test: the address could not be looked up"),
        "site.test"),
    "failed_missing": (
        ("WARNING", "site.test: this site does not exist"),
        None),
    "failed_bad_name": (
        ("WARNING", "site.test: not a valid site name"),
        None),
    "failed_no_address": (
        ("WARNING", "site.test: this site has no IPv4 or IPv6 address"),
        None),
    "failed_dns_broken": (
        ("WARNING", "site.test: the site’s DNS records are broken"),
        None),
    "failed_secure_dns": (
        ("WARNING", "site.test: secure DNS is unavailable"),
        None),
    "failed_no_network": (
        ("WARNING", "site.test: no network connection"),
        None),
    "failed_private": (
        ("WARNING", "site.test: not opened, as its name points to this computer or a device on your network"),
        "site.test"),
    "failed_blocked": (
        ("INFO", "site.test: blocked by your DNS service"),
        None),
    "dns_certificate": (
        ("WARNING", "site.test: a secure DNS server showed a certificate that is not valid. It may have changed, or someone may be intercepting the connection."),
        None),
    "dns_to_public": (
        ("WARNING", "site.test: secure DNS is unavailable, trying public DNS"),
        None),
    "dns_to_system": (
        ("WARNING", "site.test: public DNS is unavailable, using system DNS"),
        None),
    "resolved_udp": (
        ("OK", "site.test: found through public DNS (192.0.2.1)"),
        None),
    "resolved_tcp": (
        ("OK", "site.test: found through public DNS over TCP (192.0.2.1)"),
        None),
    "resolved_v6": (
        ("OK", "site.test: found an IPv6 address (192.0.2.1)"),
        None),
    "resolved_v6_udp": (
        ("OK", "site.test: found an IPv6 address through public DNS (192.0.2.1)"),
        None),
    "resolved_v6_tcp": (
        ("OK", "site.test: found an IPv6 address through public DNS over TCP (192.0.2.1)"),
        None),
}

_DETAILED = {
    "started": (
        "INFO", "Proxy started on 127.0.0.1:8881  |  fragment=2B  |  DoH=on"),
    "method": (
        "INFO", "Method: Name split"),
    "custom_dns": (
        "INFO", "Custom secure DNS endpoint selected; no DNS fallback."),
    "proxy_replaced": (
        "WARNING", "Another proxy configuration was active; it has been temporarily disabled and will be restored on stop."),
    "stopped": (
        "INFO", "Proxy stopped. GNOME desktop proxy restored."),
    "kept": (
        "INFO", "Proxy server stopped; your manual proxy change was left in place."),
    "crashed": (
        "ERROR", "Accept error — proxy stopped unexpectedly."),
    "restored_after_crash": (
        "INFO", "GNOME desktop proxy restored after the unexpected stop."),
    "recovered": (
        "INFO", "Recovered a proxy left by a previous unclean exit — GNOME desktop proxy restored."),
    "recovery_kept": (
        "INFO", "A previous unclean exit was detected, but the proxy had since been changed manually — your change was left in place."),
    "recovery_done": (
        "INFO", "A previous unclean exit was detected; your proxy settings were already back to normal."),
    "recovery_failed": (
        "WARNING", "Could not check for leftover proxy settings: reason"),
    "start_failed": (
        "ERROR", "Could not start: reason"),
    "restore_failed": (
        "ERROR", "Could not restore proxy settings: reason"),
    "login_entry_failed": (
        "WARNING", "No login entry: reason"),
    "skip_list_failed": (
        "WARNING", "Could not update the sites that skip HelloShard: reason"),
    "limit": (
        "WARNING", "Connection limit (256) reached — new connections wait for a free slot"),
    "omitted": (
        "INFO", "Activity backlog full. Omitted 1,234 older events."),
    "network_changed": (
        "INFO", "The network changed; ended connections from the previous one: 1234"),
    "sign_in": (
        "INFO", "Signing in to this network: using its own DNS until secure DNS works"),
    "sign_in_over": (
        "INFO", "Secure DNS is back on."),
    "sign_in_online": (
        "INFO", "You are online. Secure DNS is back on."),
    "sign_in_too_long": (
        "INFO", "The sign-in took too long. Secure DNS is back on."),
    "connect": (
        "INFO", "CONNECT  site.test:443"),
    "request": (
        "INFO", "Name split  http://site.test"),
    "split": (
        "INFO", "[frag 2B]  site.test:8881"),
    "skips": (
        "INFO", "site.test: skips HelloShard, passed on unchanged"),
    "using": (
        "DEBUG", "site.test: using Name split (learned)"),
    "learned": (
        "INFO", "site.test: Name split gets through, remembered for this site"),
    "retry": (
        "WARNING", "site.test: Name split got no answer, trying Record split"),
    "retry_failed": (
        "WARNING", "site.test: Name split failed, trying Record split"),
    "connection_retry": (
        "WARNING", "site.test: retrying the connection"),
    "handshake_failed": (
        "WARNING", "site.test: secure handshake failed"),
    "attempt_timeout": (
        "ERROR", "site.test: time ran out during connection setup"),
    "attempts_failed": (
        "ERROR", "site.test: secure connection failed after repeated attempts"),
    "not_secure": (
        "WARNING", "site.test: Name split got a reply, but no secure connection. Another method comes first next time"),
    "never_secure": (
        "WARNING", "site.test: no method leads to a secure connection"),
    "no_method": (
        "ERROR", "No method gets through to site.test"),
    "no_time": (
        "ERROR", "site.test: no answer in time, tried 2 of 4 methods"),
    "cut_off": (
        "WARNING", "site.test: the connection stopped partway, after 16 KB"),
    "bad_port": (
        "ERROR", "Bad port in URL: invalid request target"),
    "loop": (
        "WARNING", "Refused a request to HelloShard's own port (loop)."),
    "failed": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_timeout": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_refused": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_no_route": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_lookup": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_missing": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_bad_name": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_no_address": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_dns_broken": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_secure_dns": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_no_network": (
        "ERROR", "Could not connect to site.test:8881 -> reason"),
    "failed_private": (
        "WARNING", "Could not connect to site.test:8881 -> reason"),
    "failed_blocked": (
        "INFO", "Could not connect to site.test:8881 -> reason"),
    "dns_certificate": (
        "WARNING", "TLS certificate verification failed for 1234 DoH server(s) (site.test) — the resolver's certificate changed or the connection is being intercepted (TLS-MITM)"),
    "dns_to_public": (
        "WARNING", "All DoH servers failed (site.test): no A record  -> trying public UDP DNS"),
    "dns_to_system": (
        "WARNING", "Public DNS unavailable for site.test  -> system DNS"),
    "resolved_udp": (
        "INFO", "Resolved site.test via public UDP DNS -> 192.0.2.1"),
    "resolved_tcp": (
        "INFO", "Resolved site.test via public TCP DNS -> 192.0.2.1"),
    "resolved_v6": (
        "INFO", "Resolved site.test via DoH (IPv6) -> 192.0.2.1"),
    "resolved_v6_udp": (
        "INFO", "Resolved site.test via public UDP DNS (IPv6) -> 192.0.2.1"),
    "resolved_v6_tcp": (
        "INFO", "Resolved site.test via public TCP DNS (IPv6) -> 192.0.2.1"),
}


@pytest.mark.parametrize("kind", events.MESSAGES)
def test_wording(kind):
    event = events.make(kind, **_FIELDS)
    assert (events.shown(event), event.site) == _SHOWN[kind]
    assert event == _DETAILED[kind]


@pytest.mark.parametrize("host, port, text", [
    ("site.test", 443, "site.test"), ("site.test", 8443, "site.test:8443"),
    ("2001:db8::1", 443, "[2001:db8::1]"), ("2001:db8::1", 8443, "[2001:db8::1]:8443")])
def test_the_usual_port_is_left_out(host, port, text):
    event = events.connect(host, port)
    assert events.shown(event) == ("CONN", text) and event.site == host
    assert event[1].endswith(f":{port}")


@pytest.mark.parametrize("method", ["GET", "PROPFIND"])
def test_plain_http_requests(method):
    assert events.shown(events.request(method, "site.test", 80)) == (
        "CONN", "site.test (HTTP)")
    event = events.request(method, "site.test", 8080)
    assert events.shown(event) == ("CONN", "site.test:8080 (HTTP)")
    assert event == ("INFO", f"{method}  http://site.test:8080")


def test_internal_details_stay_out_of_the_normal_list():
    assert events.shown(("DEBUG", "DoH  some internal detail")) is None
    assert events.shown(("INFO", "some other message")) == ("INFO", "some other message")


def test_a_message_may_contain_braces():
    # A site or an error text is data, never part of the wording.
    event = events.make("start_failed", error="{host} {0} {")
    assert events.shown(event) == ("ERROR", "Could not start: {host} {0} {")


def _template(message):
    return message.detail if message.shown is None else message.shown


def _translate(monkeypatch, language):
    monkeypatch.setattr(i18n, "translation", i18n.load({}, chosen=language))


@pytest.mark.parametrize("language", [code for code in i18n.available() if code != "en"])
def test_every_normal_text_is_translated(monkeypatch, language):
    """Also catches a text that was never marked with N_()."""
    _translate(monkeypatch, language)
    for kind, message in events.MESSAGES.items():
        template = _template(message)
        words = "".join(part[0] for part in string.Formatter().parse(template))
        if words in ("", " (HTTP)"):
            continue
        event = events.make(kind, **_FIELDS)
        assert events.shown(event, translate=True)[1] != events.shown(event)[1], kind
        assert events.shown(event, translate=True)[0] == events.shown(event)[0]
        assert event == _DETAILED[kind], "the details stay in English"


def test_values_with_words_of_their_own_are_translated_too(monkeypatch):
    _translate(monkeypatch, "de")
    event = events.make("retry", host="site.test", method=shaping.name(shaping.SPLIT_NAME, 2),
                        next=shaping.name(shaping.PIECES, 2))
    english = "site.test: Name split got no answer, trying Small pieces (2 B)"
    assert event[1] == events.shown(event)[1] == english
    assert events.shown(event, translate=True)[1] == (
        "site.test: keine Antwort mit „Namensteilung“, versuche „Kleine Stücke (2 B)“")


def test_a_translated_message_may_contain_braces(monkeypatch):
    _translate(monkeypatch, "de")
    event = events.make("start_failed", error="{host} {0} {")
    assert events.shown(event, translate=True)[1].endswith(": {host} {0} {")


@pytest.mark.parametrize("error, text", [
    (TimeoutError("timed out"), "site.test: no answer in time"),
    (ConnectionRefusedError(111, "refused"), "site.test: connection refused"),
    (OSError(101, "Network is unreachable"), "site.test: your network has no route to it"),
    (socket.gaierror(socket.EAI_AGAIN, "try again"),
     "site.test: the address could not be looked up"),
    (OSError("anything else"), "site.test: could not connect")])
def test_a_failed_connection_says_why(error, text):
    event = events.failed("site.test", 443, error)
    assert events.shown(event) == ("ERROR", text) and event.site == "site.test"
    assert event.problem == problems.of(error)

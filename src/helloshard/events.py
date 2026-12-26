"""Every message Activity can show, in one place.

The proxy says which message it means and gives the details, such as the site.
Nothing has to read a finished sentence to find out what happened, so the
wording can change without breaking the list, its menus or diagnostics.

Internal details stay plain ("DEBUG", text) pairs. Only "Detailed activity"
shows them.
"""
from __future__ import annotations

from typing import NamedTuple

from helloshard import problems


class Message(NamedTuple):
    level: str
    detail: str                 # for "Detailed activity"
    shown: str | None = None    # otherwise: None for the same text, "" for nothing
    shown_level: str = ""       # if it differs from `level`
    problem: str = problems.OTHER
    menu: bool = False          # offer to test or skip the site it is about


# {place} is the site, with its port where that is not the usual one.
_FAILED = "Could not connect to {host}:{port} -> {error}"
_SECURE_AGAIN = "Secure DNS is back on."

MESSAGES = {
    # The session
    "started": Message(
        "INFO", "Proxy started on 127.0.0.1:{port}  |  fragment={fragment}B  |  DoH={doh}",
        "Started — listening on port {port}  ·  fragment {fragment}B  ·  {dns}", "OK"),
    "method": Message("INFO", "Method: {method}"),
    "custom_dns": Message("INFO", "Custom secure DNS endpoint selected; no DNS fallback."),
    "proxy_replaced": Message(
        "WARNING", "An automatic proxy configuration was active; it has been "
        "temporarily disabled and will be restored on stop.", problem=problems.PROXY_REPLACED),
    "stopped": Message("INFO", "Proxy stopped. GNOME desktop proxy restored.",
                       "Stopped — system proxy restored", "OK"),
    "kept": Message("INFO", "Proxy server stopped; your manual proxy change was left in place."),
    "crashed": Message("ERROR", "Accept error — proxy stopped unexpectedly.",
                       "Proxy stopped unexpectedly", problem=problems.STOPPED),
    "restored_after_crash": Message(
        "INFO", "GNOME desktop proxy restored after the unexpected stop."),
    "recovered": Message("INFO", "Recovered a proxy left by a previous unclean exit — "
                                 "GNOME desktop proxy restored."),
    "recovery_kept": Message(
        "INFO", "A previous unclean exit was detected, but the proxy had since "
        "been changed manually — your change was left in place."),
    "recovery_done": Message("INFO", "A previous unclean exit was detected; your proxy settings "
                                     "were already back to normal."),
    "recovery_failed": Message("WARNING", "Could not check for leftover proxy settings: {error}",
                               problem=problems.RECOVERY),
    "start_failed": Message("ERROR", "Could not start: {error}", problem=problems.START),
    "restore_failed": Message("ERROR", "Could not restore proxy settings: {error}",
                              problem=problems.RESTORE),
    "login_entry_failed": Message("WARNING", "No login entry: {error}",
                                  problem=problems.LOGIN_ENTRY),
    "skip_list_failed": Message(
        "WARNING", "Could not update the sites that skip HelloShard: {error}",
        problem=problems.SKIP_LIST),
    "limit": Message("WARNING", "Connection limit ({limit}) reached — "
                                "new connections wait for a free slot", problem=problems.LIMIT),
    "omitted": Message("INFO", "Activity backlog full. Omitted {count:,} older events."),

    # The network
    "network_changed": Message("INFO", "The network changed; ended connections "
                                       "from the previous one: {count}"),
    "sign_in": Message("INFO", "Signing in to this network: using its own DNS "
                               "until secure DNS works"),
    "sign_in_over": Message("INFO", _SECURE_AGAIN),
    "sign_in_online": Message("INFO", "You are online. " + _SECURE_AGAIN),
    "sign_in_too_long": Message("INFO", "The sign-in took too long. " + _SECURE_AGAIN),

    # Connections
    "connect": Message("INFO", "CONNECT  {place_in_full}", "→  {place}", "CONN", menu=True),
    "request": Message("INFO", "{method}  http://{place}", "→  {place}  (HTTP)", "CONN",
                       menu=True),
    # Only confirms what "connect" announced.
    "split": Message("INFO", "[frag {fragment}B]  {host}:{port}", ""),
    "skips": Message("INFO", "{host}: skips HelloShard, passed on unchanged", menu=True),
    "using": Message("DEBUG", "{host}: using {method} (learned)", "", menu=True),
    "learned": Message("INFO", "{host}: {method} gets through, remembered for this site",
                       menu=True),
    "retry": Message("WARNING", "{host}: {method} got no answer, trying {next}",
                     problem=problems.RETRY, menu=True),
    "retry_failed": Message("WARNING", "{host}: {method} failed, trying {next}",
                            problem=problems.RETRY, menu=True),
    "not_secure": Message(
        "WARNING", "{host}: {method} got a reply, but no secure connection. "
        "Another method comes first next time", problem=problems.HANDSHAKE, menu=True),
    "never_secure": Message("WARNING", "{host}: no method leads to a secure connection",
                            problem=problems.HANDSHAKE, menu=True),
    "no_method": Message("ERROR", "No method gets through to {host}",
                         problem=problems.NO_METHOD, menu=True),
    "cut_off": Message("WARNING", "{host}: the connection stopped partway, after {size} KB",
                       problem=problems.CUT_OFF, menu=True),
    "bad_port": Message("ERROR", "Bad port in URL: invalid request target",
                        "Invalid port in request URL", problem=problems.BAD_REQUEST),
    "loop": Message("WARNING", "Refused a request to HelloShard's own port (loop).",
                    problem=problems.LOOP),

    # Connections that failed. See failed().
    "failed": Message("ERROR", _FAILED, "Could not reach {host}", menu=True),
    "failed_missing": Message("ERROR", _FAILED, "{host} — host does not exist", "WARNING"),
    "failed_bad_name": Message("ERROR", _FAILED, "{host} — not a valid site name", "WARNING"),
    "failed_no_address": Message("ERROR", _FAILED, "{host} — no IPv4/IPv6 address", "WARNING"),
    "failed_dns_broken": Message("ERROR", _FAILED, "{host} — the site’s DNS records are broken",
                                 "WARNING"),
    "failed_secure_dns": Message("ERROR", _FAILED, "{host} — secure DNS unavailable", "WARNING"),
    "failed_private": Message("WARNING", _FAILED, "{host}: not opened, as its name points to this "
                                                  "computer or a device on your network", menu=True),
    # A name the DNS service blocks, such as an ad server, is no problem.
    "failed_blocked": Message("INFO", _FAILED, "{host} — blocked by your DNS service"),

    # Lookups
    "dns_certificate": Message(
        "WARNING", "TLS certificate verification failed for {count} DoH server(s) ({host}) — "
        "the resolver's certificate changed or the connection is being intercepted (TLS-MITM)",
        problem=problems.DNS_CERTIFICATE),
    "dns_to_public": Message(
        "WARNING", "All DoH servers failed ({host}): no A record  -> trying public UDP DNS",
        "Secure DNS unavailable for {host} — trying public DNS", problem=problems.SECURE_DNS),
    "dns_to_system": Message(
        "WARNING", "Public DNS unavailable for {host}  -> system DNS",
        "Public DNS unreachable for {host} — using system DNS", problem=problems.PUBLIC_DNS),
    "resolved_udp": Message("INFO", "Resolved {host} via public UDP DNS -> {ip}",
                            "Resolved {host} via public DNS  ({ip})", "OK"),
    "resolved_tcp": Message("INFO", "Resolved {host} via public TCP DNS -> {ip}",
                            "Resolved {host} via TCP DNS  ({ip})", "OK"),
    "resolved_v6": Message("INFO", "Resolved {host} via DoH (IPv6) -> {ip}",
                           "Resolved {host} via IPv6  ({ip})", "OK"),
    "resolved_v6_udp": Message("INFO", "Resolved {host} via public UDP DNS (IPv6) -> {ip}",
                               "Resolved {host} via IPv6 public DNS  ({ip})", "OK"),
    "resolved_v6_tcp": Message("INFO", "Resolved {host} via public TCP DNS (IPv6) -> {ip}",
                               "Resolved {host} via IPv6 TCP DNS  ({ip})", "OK"),
}


class Event(tuple):
    """The (level, text) pair of a detailed entry, which also knows its message.
    Equal pairs count as the same event, so repeats share a row."""

    def __new__(cls, kind, fields, problem):
        message = MESSAGES[kind]
        event = super().__new__(cls, (message.level, message.detail.format(**fields)))
        event.kind = kind
        event.fields = fields
        event.problem = problem or message.problem
        return event

    @property
    def site(self):
        """The site to offer actions for, or None."""
        return self.fields["host"] if MESSAGES[self.kind].menu else None


def make(kind, *, problem=None, **fields):
    return Event(kind, fields, problem)


def _place(host, port, usual):
    host = f"[{host}]" if ":" in host else host
    return host if port == usual else f"{host}:{port}"


def connect(host, port):
    return make("connect", host=host, place=_place(host, port, 443),
                place_in_full=_place(host, port, None))


def request(method, host, port):
    return make("request", method=method, host=host, place=_place(host, port, 80))


_FAILURES = {
    problems.SITE_MISSING: "failed_missing", problems.NO_ADDRESS: "failed_no_address",
    problems.DNS_BROKEN: "failed_dns_broken", problems.SECURE_DNS: "failed_secure_dns",
    problems.PRIVATE: "failed_private", problems.BAD_NAME: "failed_bad_name",
    problems.BLOCKED: "failed_blocked",
}


def failed(host, port, error):
    """A connection that could not be opened, for whatever reason."""
    problem = problems.of(error)
    return make(_FAILURES.get(problem, "failed"), problem=problem,
                host=host, port=port, error=error)


def shown(event):
    """(level, text) for the normal list, or None to leave it out."""
    kind = getattr(event, "kind", None)
    if kind is None:
        return None if event[0] == "DEBUG" else tuple(event)
    message = MESSAGES[kind]
    if message.shown == "":
        return None
    text = event[1] if message.shown is None else message.shown.format(**event.fields)
    return message.shown_level or message.level, text

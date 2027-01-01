"""Every message Activity can show, in one place.

The proxy says which message it means and gives the details, such as the site.
Nothing has to read a finished sentence to find out what happened, so the
wording can change without breaking the list, its menus or diagnostics.

The normal texts are translated. The details for "Detailed activity" stay in
English, and so does a copied log, so bug reports read the same for everyone.

Internal details stay plain ("DEBUG", text) pairs. Only "Detailed activity"
shows them.
"""
from __future__ import annotations

from typing import NamedTuple

from helloshard import problems
from helloshard.i18n import N_, _, local


class Message(NamedTuple):
    level: str
    detail: str                 # for "Detailed activity"
    shown: str | None = None    # otherwise: None for the same text, "" for nothing
    shown_level: str = ""       # if it differs from `level`
    problem: str = problems.OTHER
    menu: bool = False          # offer to test or skip the site it is about


# {place} is the site, with its port where that is not the usual one. The normal
# texts are marked for translation, and `shown` translates them.
_FAILED = "Could not connect to {host}:{port} -> {error}"

MESSAGES = {
    # The session
    "started": Message(
        "INFO", "Proxy started on 127.0.0.1:{port}  |  fragment={fragment}B  |  DoH={doh}",
        N_("Started on port {port} · {dns}"), "OK"),
    "method": Message("INFO", N_("Method: {method}")),
    "custom_dns": Message("INFO", "Custom secure DNS endpoint selected; no DNS fallback.",
                          N_("Secure DNS uses only your custom resolver")),
    "proxy_replaced": Message(
        "WARNING", "Another proxy configuration was active; it has been "
        "temporarily disabled and will be restored on stop.",
        N_("Your own proxy setting is paused until you turn HelloShard off. If your network "
           "needs it, sites will not open until then."),
        problem=problems.PROXY_REPLACED),
    "stopped": Message("INFO", "Proxy stopped. GNOME desktop proxy restored.",
                       N_("Stopped, and your proxy settings were restored"), "OK"),
    "kept": Message("INFO", "Proxy server stopped; your manual proxy change was left in place.",
                    N_("Stopped. The proxy settings had been changed meanwhile, so they were "
                       "left alone.")),
    "crashed": Message("ERROR", "Accept error — proxy stopped unexpectedly.",
                       N_("The proxy stopped unexpectedly"), problem=problems.STOPPED),
    "restored_after_crash": Message(
        "INFO", "GNOME desktop proxy restored after the unexpected stop.",
        N_("Your previous proxy settings were restored.")),
    "recovered": Message(
        "INFO", "Recovered a proxy left by a previous unclean exit — "
        "GNOME desktop proxy restored.",
        N_("HelloShard did not close properly last time. Your proxy settings were restored.")),
    "recovery_kept": Message(
        "INFO", "A previous unclean exit was detected, but the proxy had since "
        "been changed manually — your change was left in place.",
        N_("HelloShard did not close properly last time. The proxy settings had been changed "
           "since, so they were left alone.")),
    "recovery_done": Message(
        "INFO", "A previous unclean exit was detected; your proxy settings "
        "were already back to normal.",
        N_("HelloShard did not close properly last time. Your proxy settings were already "
           "back to normal.")),
    "recovery_failed": Message(
        "WARNING", N_("Could not check for leftover proxy settings: {error}"),
        problem=problems.RECOVERY),
    "start_failed": Message("ERROR", N_("Could not start: {error}"), problem=problems.START),
    "restore_failed": Message("ERROR", N_("Could not restore proxy settings: {error}"),
                              problem=problems.RESTORE),
    "login_entry_failed": Message(
        "WARNING", "No login entry: {error}",
        N_("HelloShard could not add itself to the apps that start at login: {error}"),
        problem=problems.LOGIN_ENTRY),
    "skip_list_failed": Message(
        "WARNING", N_("Could not update the sites that skip HelloShard: {error}"),
        problem=problems.SKIP_LIST),
    "limit": Message(
        "WARNING", "Connection limit ({limit}) reached — "
        "new connections wait for a free slot",
        N_("Connection limit ({limit}) reached. New connections wait until others end."),
        problem=problems.LIMIT),
    "omitted": Message("INFO", "Activity backlog full. Omitted {count:,} older events.",
                       N_("Too much activity to show. Older events left out: {count}")),

    # The network
    "network_changed": Message(
        "INFO", "The network changed; ended connections from the previous one: {count}",
        N_("The network changed. Connections ended from the previous one: {count}")),
    "sign_in": Message("INFO", "Signing in to this network: using its own DNS "
                               "until secure DNS works",
                       N_("Signing in to this network. Its own DNS is used until secure DNS "
                          "works.")),
    "sign_in_over": Message("INFO", N_("Secure DNS is back on.")),
    "sign_in_online": Message("INFO", N_("You are online. Secure DNS is back on.")),
    "sign_in_too_long": Message(
        "INFO", N_("The sign-in took too long. Secure DNS is back on.")),

    # Connections
    "connect": Message("INFO", "CONNECT  {place_in_full}", "{place}", "CONN", menu=True),
    "request": Message("INFO", "{method}  http://{place}", "{place} (HTTP)", "CONN", menu=True),
    # Only confirms what "connect" announced.
    "split": Message("INFO", "[frag {fragment}B]  {host}:{port}", ""),
    "skips": Message("INFO", N_("{host}: skips HelloShard, passed on unchanged"), menu=True),
    "using": Message("DEBUG", "{host}: using {method} (learned)", "", menu=True),
    "learned": Message("INFO", N_("{host}: {method} gets through, remembered for this site"),
                       menu=True),
    "retry": Message("WARNING", N_("{host}: {method} got no answer, trying {next}"),
                     problem=problems.RETRY, menu=True),
    "retry_failed": Message("WARNING", N_("{host}: {method} failed, trying {next}"),
                            problem=problems.RETRY, menu=True),
    "connection_retry": Message("WARNING", N_("{host}: retrying the connection"),
                                 problem=problems.CONNECTION_RETRY, menu=True),
    "handshake_failed": Message("WARNING", N_("{host}: secure handshake failed"),
                                 problem=problems.HANDSHAKE, menu=True),
    "attempt_timeout": Message("ERROR", N_("{host}: time ran out during connection setup"),
                                problem=problems.TIMEOUT, menu=True),
    "attempts_failed": Message("ERROR", N_("{host}: secure connection failed after repeated attempts"),
                                problem=problems.HANDSHAKE, menu=True),
    "not_secure": Message(
        "WARNING", "{host}: {method} got a reply, but no secure connection. "
        "Another method comes first next time",
        N_("{host}: {method} got a reply, but no secure connection. "
           "Another method comes first next time."), problem=problems.HANDSHAKE, menu=True),
    "never_secure": Message("WARNING", N_("{host}: no method leads to a secure connection"),
                            problem=problems.HANDSHAKE, menu=True),
    "no_method": Message("ERROR", "No method gets through to {host}",
                         N_("{host}: no method gets through"),
                         problem=problems.NO_METHOD, menu=True),
    "no_time": Message("ERROR", N_("{host}: no answer in time, tried {tried} of {all} methods"),
                       problem=problems.NO_TIME, menu=True),
    "cut_off": Message(
        "WARNING", N_("{host}: the connection stopped partway, after {size} KB"),
        problem=problems.CUT_OFF, menu=True),
    "bad_port": Message("ERROR", "Bad port in URL: invalid request target",
                        N_("An app asked for an address with an invalid port"),
                        problem=problems.BAD_REQUEST),
    "loop": Message("WARNING", "Refused a request to HelloShard's own port (loop).",
                    N_("Refused a request to HelloShard’s own port"), problem=problems.LOOP),

    # Connections that failed. See failed().
    "failed": Message("ERROR", _FAILED, N_("{host}: could not connect"), menu=True),
    "failed_timeout": Message("ERROR", _FAILED, N_("{host}: no answer in time"), menu=True),
    "failed_refused": Message("ERROR", _FAILED, N_("{host}: connection refused"), menu=True),
    "failed_no_route": Message("ERROR", _FAILED, N_("{host}: your network has no route to it"),
                               menu=True),
    "failed_lookup": Message("ERROR", _FAILED, N_("{host}: the address could not be looked up"),
                             menu=True),
    "failed_missing": Message("ERROR", _FAILED, N_("{host}: this site does not exist"),
                              "WARNING"),
    "failed_bad_name": Message("ERROR", _FAILED, N_("{host}: not a valid site name"),
                               "WARNING"),
    "failed_no_address": Message("ERROR", _FAILED,
                                 N_("{host}: this site has no IPv4 or IPv6 address"), "WARNING"),
    "failed_dns_broken": Message("ERROR", _FAILED,
                                 N_("{host}: the site’s DNS records are broken"), "WARNING"),
    "failed_secure_dns": Message("ERROR", _FAILED, N_("{host}: secure DNS is unavailable"),
                                 "WARNING"),
    "failed_no_network": Message("ERROR", _FAILED, N_("{host}: no network connection"),
                                 "WARNING"),
    "failed_private": Message(
        "WARNING", _FAILED, N_("{host}: not opened, as its name points to this "
                               "computer or a device on your network"), menu=True),
    # A name the DNS service blocks, such as an ad server, is no problem.
    "failed_blocked": Message("INFO", _FAILED, N_("{host}: blocked by your DNS service")),

    # Lookups
    "dns_certificate": Message(
        "WARNING", "TLS certificate verification failed for {count} DoH server(s) ({host}) — "
        "the resolver's certificate changed or the connection is being intercepted (TLS-MITM)",
        N_("{host}: a secure DNS server showed a certificate that is not valid. It may have "
           "changed, or someone may be intercepting the connection."),
        problem=problems.DNS_CERTIFICATE),
    "dns_to_public": Message(
        "WARNING", "All DoH servers failed ({host}): no A record  -> trying public UDP DNS",
        N_("{host}: secure DNS is unavailable, trying public DNS"), problem=problems.SECURE_DNS),
    "dns_to_system": Message(
        "WARNING", "Public DNS unavailable for {host}  -> system DNS",
        N_("{host}: public DNS is unavailable, using system DNS"), problem=problems.PUBLIC_DNS),
    "resolved_udp": Message("INFO", "Resolved {host} via public UDP DNS -> {ip}",
                            N_("{host}: found through public DNS ({ip})"), "OK"),
    "resolved_tcp": Message("INFO", "Resolved {host} via public TCP DNS -> {ip}",
                            N_("{host}: found through public DNS over TCP ({ip})"), "OK"),
    "resolved_v6": Message("INFO", "Resolved {host} via DoH (IPv6) -> {ip}",
                           N_("{host}: found an IPv6 address ({ip})"), "OK"),
    "resolved_v6_udp": Message("INFO", "Resolved {host} via public UDP DNS (IPv6) -> {ip}",
                               N_("{host}: found an IPv6 address through public DNS ({ip})"),
                               "OK"),
    "resolved_v6_tcp": Message(
        "INFO", "Resolved {host} via public TCP DNS (IPv6) -> {ip}",
        N_("{host}: found an IPv6 address through public DNS over TCP ({ip})"), "OK"),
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
    problems.BLOCKED: "failed_blocked", problems.TIMEOUT: "failed_timeout",
    problems.REFUSED: "failed_refused", problems.NO_ROUTE: "failed_no_route",
    problems.DNS_FAILED: "failed_lookup", problems.NO_NETWORK: "failed_no_network",
}


def failed(host, port, error):
    """A connection that could not be opened, for whatever reason."""
    problem = problems.of(error)
    return make(_FAILURES.get(problem, "failed"), problem=problem,
                host=host, port=port, error=error)


def shown(event, translate=False):
    """(level, text) for the normal list, or None to leave it out. The text is
    in English, or in the user's language."""
    kind = getattr(event, "kind", None)
    if kind is None:
        return None if event[0] == "DEBUG" else tuple(event)
    message = MESSAGES[kind]
    if message.shown == "":
        return None
    text = message.detail if message.shown is None else message.shown
    fields = event.fields
    if translate:
        text = _(text)
        fields = {name: local(value) for name, value in fields.items()}
    return message.shown_level or message.level, text.format(**fields)

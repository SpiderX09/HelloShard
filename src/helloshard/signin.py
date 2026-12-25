"""Signing in to a network, such as a hotel's or a café's Wi-Fi.

Until you sign in, such a network blocks secure DNS, and often the address of
its sign-in page is known to its own DNS only. So the page cannot open through
HelloShard. While a SignIn is active, the proxy asks the network's DNS instead.

It begins only when the user asks for it: a network can claim to need a sign-in
just to see lookups. It ends by itself, at the latest after LIMIT seconds.
"""
from __future__ import annotations

import threading
import time

# Opened in the browser for the network to redirect to its sign-in page. That
# only works over plain HTTP, and this site promises never to use anything
# else. Browsers insist on HTTPS for GNOME's own check page.
PAGE = "http://neverssl.com/"

LIMIT = 600.0         # seconds
CHECK_EVERY = 3.0     # seconds between tries of secure DNS

ONLINE, ENDED, TIMED_OUT, STOPPED = "online", "ended", "timed out", "stopped"


class SignIn:
    def __init__(self, secure_dns_works, finished, expected=True,
                 limit=None, every=None):
        """`secure_dns_works` is asked, on a thread of its own, whether secure
        DNS answers. `finished(outcome)` is called once, on any thread.
        `expected` says that the desktop reported a network to sign in to."""
        self._works = secure_dns_works
        self._finished = finished
        self._expected = expected
        self._limit = LIMIT if limit is None else limit
        self._every = CHECK_EVERY if every is None else every
        self.outcome = None
        self._over = threading.Event()
        self._lock = threading.Lock()

    def start(self):
        threading.Thread(target=self._watch, daemon=True).start()

    @property
    def active(self):
        return not self._over.is_set()

    def end(self, outcome=ENDED):
        with self._lock:
            if self._over.is_set():
                return
            self.outcome = outcome
            self._over.set()
        self._finished(outcome)

    def _watch(self):
        deadline = time.monotonic() + self._limit
        if self._works():
            if not self._expected:
                self.end(ONLINE)        # there was nothing to sign in to
                return
            # This network lets secure DNS through before the sign-in, so it
            # cannot tell when that is done. The desktop can, or the user.
            self._over.wait(deadline - time.monotonic())
        while not self._over.wait(min(self._every, max(0, deadline - time.monotonic()))):
            if time.monotonic() >= deadline:
                self.end(TIMED_OUT)
            elif self._works():
                self.end(ONLINE)

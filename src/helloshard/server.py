"""Proxy server thread and GNOME proxy-session lifecycle."""
from __future__ import annotations

import errno
import select
import socket
import struct
import subprocess
import threading
import time

from helloshard.activity import ActivityBuffer
from helloshard.config import MAX_CONNECTIONS
from helloshard.proxy import handle_client
from helloshard.doh import close_idle
from helloshard.dns_secure import secure_dns_works, validate_custom_doh_url
from helloshard.dns_state import (
    clear_caches, expect_recovery, forget_recovery, secure_dns_counts, secure_dns_failures,
    secure_dns_times)
from helloshard.linuxproxy import (
    UnrecordableProxyValue, proxy_enable, proxy_restore, proxy_update_skip,
    recover_orphaned_proxy,
)
from helloshard import events, learned, networks, shaping, signin, skiplist
from helloshard.i18n import N_, Text
from helloshard.routes import is_stranded

_TRANSIENT_ERRNO = frozenset(
    getattr(errno, name) for name in (
        "EINTR", "EMFILE", "ENFILE", "ENOBUFS",
        "ENOMEM", "EPROTO", "ECONNABORTED", "ECONNRESET", "EAGAIN", "EWOULDBLOCK")
    if hasattr(errno, name))

# How long transient errors may follow one another, with no successful accept
# and no quiet timeout in between, before the loop treats them as fatal. A
# condition that never clears (say, the process is out of descriptors for
# good) must still end in the fail-safe rather than a proxy that silently
# accepts nothing.
_TRANSIENT_FAILURE_BUDGET = 30.0
_TRANSIENT_BACKOFF = 0.05   # seconds between retries during such a run

# Backpressure: at the connection cap the loop stops accepting and lets new
# clients wait in the kernel backlog until a handler finishes. It re-checks
# the stop event every _SLOT_WAIT seconds while it waits, and says so in the
# log at most once every _LIMIT_WARNING_INTERVAL seconds.
_SLOT_WAIT = 1.0
_LIMIT_WARNING_INTERVAL = 30.0
# At the cap, a connection silent for this many seconds gives up its place.
_IDLE_ENOUGH = 60.0


def _err_code(exc):
    return getattr(exc, "errno", None)


def _is_transient_accept_error(exc):
    """True if an accept() error only concerns one connection or a passing
    shortage, so the loop should keep serving."""
    err = getattr(exc, "errno", None)
    return err in _TRANSIENT_ERRNO


def _is_waiting(listener):
    """Whether a client is waiting to be accepted."""
    poller = select.poll()
    try:
        poller.register(listener, select.POLLIN)
        return bool(poller.poll(0))
    except (OSError, ValueError):
        return False            # closed by stop()


def _silent_for(sock):
    """Seconds since anything passed over `sock`, as the kernel counts them."""
    try:
        info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 64)
        # struct tcp_info in linux/tcp.h: 8 bytes, then 32-bit fields.
        sent, _acked, received = struct.unpack_from("=3I", info, 8 + 9 * 4)
    except (OSError, struct.error):
        return 0.0
    return min(sent, received) / 1000


class _Connections:
    """The open sockets of one session, so Stop can end them all. Also counts
    connections for the status display."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sockets = set()
        self._opened = {}       # client socket: all sockets of its connection
        self._closed = False
        self.total = 0
        self.active = 0
        self.most = 0           # at the same time

    def opened(self, client, sockets):
        """`sockets` is the caller's own list, which it may still add to."""
        with self._lock:
            self.total += 1
            self.active += 1
            self.most = max(self.most, self.active)
            self._opened[client] = sockets

    def finished(self, client):
        with self._lock:
            self.active -= 1
            self._opened.pop(client, None)

    def close_idlest(self):
        """End the connection that has been silent the longest, if that is
        long enough. Returns whether there was one."""
        with self._lock:
            idle = [(_silent_for(client), client) for client in self._opened]
            seconds, client = max(idle, key=lambda entry: entry[0], default=(0.0, None))
            if seconds < _IDLE_ENOUGH:
                return False
            sockets = list(self._opened.pop(client))
            # Hung up while the lock keeps their handler from closing them.
            for sock in sockets:
                self._hang_up(sock)
        return True

    def add(self, sock):
        with self._lock:
            if not self._closed:
                self._sockets.add(sock)
                return
        self._hang_up(sock)

    def discard(self, *socks):
        with self._lock:
            self._sockets.difference_update(socks)

    def close_all(self):
        with self._lock:
            self._closed = True
            socks = list(self._sockets)
        for sock in socks:
            self._hang_up(sock)

    def close_stranded(self):
        """End the connections whose own address this computer no longer has, or
        whose network no longer takes what they send, and return how many."""
        with self._lock:
            socks = list(self._sockets)
        stranded = []
        for sock in socks:
            try:
                address = sock.getsockname()[0]
                if address and (is_stranded(address)
                                or networks.left_behind(address, sock.getpeername()[0])):
                    stranded.append(sock)
            except OSError:
                continue
        # Their handlers can take a while to finish, and the desktop reports one
        # change several times. Each must count only once.
        self.discard(*stranded)
        for sock in stranded:
            self._hang_up(sock)
        return len(stranded)

    @staticmethod
    def _hang_up(sock):
        # Only shut down: the handler thread owns the descriptor.
        try: sock.shutdown(socket.SHUT_RDWR)
        except OSError: pass


class ProxyServer:
    def __init__(self):
        self._sock    = None
        self._stop    = threading.Event()
        self._thread  = None
        self._lock    = threading.Lock()
        self.log_q    = ActivityBuffer()
        self.port     = None
        self.addr     = None
        self.replaced_proxy = False  # whether Start set the user's own proxy aside
        self.started_at = None       # time.monotonic() of the last Start
        self._slept_before = 0.0     # networks.suspended_seconds() then
        self.skip     = skiplist.everything((), True)
        self._conns   = _Connections()
        self._sign_in = None         # the current or last signin.SignIn
        self._sign_in_network = ""   # networks.current() where it was allowed
        self._sign_in_link = ""      # and networks.link()
        self._network = networks.current(), networks.links()    # the last one seen
        self._other_network_at = None       # since when it may be another one
        self._was_offline = not self._network[1]
        self._network_changes = 0
        self._network_changed_at = None     # by BOOTTIME, which includes sleep
        self._wakes = 0
        self._ended_by_network = 0
        # Serializes every change to the system proxy made on behalf of this
        # server across the UI and accept threads.
        # Lock order: _lock before _sys_lock, never the other way round.
        self._sys_lock = threading.RLock()
        # Set by the fail-safe; the UI collects it with take_unexpected_stop().
        self._unexpected_stop = threading.Event()

    def recover(self):
        """Self-heal a proxy left stranded by a previous ungraceful exit.

        Runs once at startup, before any new session, so merely opening the app
        undoes a proxy left behind by a prior force-kill / power-loss / shutdown.
        Footprint-gated: the genuine baseline is put back only when the live
        proxy is still exactly what HelloShard applied; if the user changed it
        between the crash and this launch, that change is left in place. A clean
        state is a no-op and logs nothing (no false recovery).
        """
        try:
            result = recover_orphaned_proxy()
        except Exception as exc:
            result = None
            self.log_q.put(events.make("recovery_failed", error=exc))
        if result == "restored":
            self.log_q.put(events.make("recovered"))
        elif result == "kept":
            self.log_q.put(events.make("recovery_kept"))
        elif result == "already":
            self.log_q.put(events.make("recovery_done"))

    def start(self, port, frag, use_doh, doh_url=None, fallback=False,
              method=0):
        """Bind 127.0.0.1:port (0 picks a free port), start serving, then
        point the current user's GNOME proxy settings at it."""
        doh_url = validate_custom_doh_url(doh_url)
        if doh_url and not use_doh:
            raise ValueError("Enable Secure DNS to use a custom DoH endpoint.")
        with self._lock:
            if self._thread and self._thread.is_alive():
                return

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                sock.listen(256)
                sock.settimeout(1.0)
                # The port really bound: the requested one, or the one the OS
                # picked for port 0. This is what clients get pointed at.
                port = sock.getsockname()[1]
            except Exception:
                try: sock.close()
                except OSError: pass
                raise
            clear_caches()
            forget_recovery()
            learned.shared().forget_failures()
            self._conns = _Connections()
            self.port = port
            self.addr = f"127.0.0.1:{port}"
            self._sock = sock
            self._stop.clear()
            # A fail-safe notice from an earlier session is stale now that a
            # new one starts; the UI must not flip this one to "Stopped".
            self._unexpected_stop.clear()
            thread = threading.Thread(target=self._run,
                                      args=(frag, use_doh, doh_url, fallback, method),
                                      daemon=True)
            self._thread = thread
            try:
                # Serve the port first, so clients are never pointed at a port
                # nobody accepts on.
                thread.start()
                self.replaced_proxy = self._apply_system_proxy()
            except BaseException:
                self._abort_start(sock)
                raise
            self.log_q.put(events.make("started", port=port, fragment=frag,
                                       doh="on" if use_doh else "off",
                                       dns=Text(N_("Secure DNS") if use_doh
                                                else N_("System DNS"))))
            self.started_at = time.monotonic()
            self._slept_before = networks.suspended_seconds()
            self.log_q.put(events.make("method", method=shaping.name(method, frag)))
            if self.replaced_proxy:
                self.log_q.put(events.make("proxy_replaced"))
            if doh_url:
                self.log_q.put(events.make("custom_dns"))

    def _abort_start(self, sock):
        """Undo a start() that failed after binding (called with _lock held):
        close the port and put back whatever part of the system proxy was
        already applied, so a failed Start never leaves either behind."""
        self._stop.set()
        thread = self._thread
        # Closing a listening socket from another thread does not reliably
        # interrupt accept() on Linux. Shutdown wakes the accept loop; joining
        # it before returning ensures a failed Start never leaves its port
        # briefly accepting connections or a daemon thread behind.
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try: sock.close()
        except OSError: pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        self._sock = None
        self._thread = None
        self._conns.close_all()
        with self._sys_lock:
            try:
                proxy_restore()
            except Exception:
                pass

    def _apply_system_proxy(self):
        """Apply the local listener to the current user's GNOME settings."""
        with self._sys_lock:
            return proxy_enable(self.addr, self.skip)

    def set_skip(self, entries):
        """The sites that skip HelloShard, as skiplist.everything() gives
        them. Applied at once while the proxy is on. False if GNOME's list
        was changed by something else, and so was left alone."""
        self.skip = tuple(entries)
        if not self.has_session:
            return True
        with self._sys_lock:
            try:
                # The newest list, even if this call was overtaken by another.
                return proxy_update_skip(self.skip)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                self.log_q.put(events.make("skip_list_failed", error=exc))
                return False

    def _count_network(self, settled=False):
        """For diagnostics. The desktop reports much smaller changes too."""
        now = networks.current(), networks.links()
        with self._lock:
            if not now[1]:
                self._was_offline = True
                return
            back, self._was_offline = self._was_offline, False
            if networks.same(now, self._network):
                # Keep the name until there is another: the router can show up
                # late, and turn out to be a different one.
                self._network = now[0] or self._network[0], now[1]
                self._other_network_at = None
                if back:
                    expect_recovery()
                return
            if back or self._other_network_at is None:      # not when only named later
                expect_recovery()
            at = self._other_network_at or time.clock_gettime(time.CLOCK_BOOTTIME)
            if self._network[1]:
                if not now[0] and not settled:
                    self._other_network_at = at     # its router will tell
                    return
                self._network_changes += 1
                self._network_changed_at = at
            self._network = now
            self._other_network_at = None

    def health(self):
        """How things have gone since launch, without naming any network."""
        self._count_network(settled=True)
        with self._lock:
            name, attached = self._network
            changed = self._network_changed_at
            answered, failed = secure_dns_counts()
            return {
                "running": None if self.started_at is None or self._thread is None
                else time.monotonic() - self.started_at,
                "asleep": networks.suspended_seconds() - self._slept_before,
                "most": self._conns.most, "times": secure_dns_times(),
                "network": "router identified" if ":" in name else
                "router not identified" if attached else "none",
                "changes": self._network_changes,
                "changed": None if changed is None
                else time.clock_gettime(time.CLOCK_BOOTTIME) - changed,
                "wakes": self._wakes, "ended": self._ended_by_network,
                "answered": answered, "failed": failed,
                "failing": secure_dns_failures()}

    def network_changed(self, resumed=False):
        """Let go of connections made through a network that is gone, so apps
        open new ones now instead of waiting for replies that cannot come."""
        self._count_network()
        with self._lock:
            self._wakes += resumed
            if self._on_sign_in_network() is False:
                if self.signing_in:
                    self.end_sign_in()
                self._sign_in = None            # it says nothing about this one
        learned.shared().forget_failures()
        ended = self._conns.close_stranded()
        if ended:
            self._ended_by_network += ended
            self.log_q.put(events.make("network_changed", count=ended))

    @property
    def signing_in(self):
        """True while names are looked up with the network's own DNS."""
        sign_in = self._sign_in
        return sign_in is not None and sign_in.active

    def _on_sign_in_network(self):
        """Whether this is still the network the sign-in was allowed on. None
        while its router is out of sight, which can pass. Needs _lock."""
        # In this order: a router read after the link could be the next network's.
        network, link = networks.current(), networks.link()
        if ":" in self._sign_in_network:        # a router's hardware address
            return network == self._sign_in_network if network else None
        # Nothing names the network, so any change to the link may be another
        # one. Never carry the user's permission over to that.
        if not link or link != self._sign_in_link:
            return False
        self._sign_in_network = network         # the router can show up late
        return True

    def _network_dns_allowed(self):
        """A new request can beat the desktop's network-change signal."""
        sign_in = self._sign_in
        if sign_in is None or not sign_in.active:
            return False
        with self._lock:
            if sign_in is not self._sign_in:
                return False
            same = self._on_sign_in_network()
        if same is False:
            sign_in.end()
        return bool(same) and sign_in.active

    @property
    def signed_in(self):
        """True once secure DNS came back during a sign-in on this network. The
        desktop can take minutes to notice the same."""
        sign_in = self._sign_in
        return sign_in is not None and sign_in.outcome == signin.ONLINE

    def begin_sign_in(self, doh_url=None, expected=True):
        """Use the network's own DNS until secure DNS works, for a sign-in page.
        See signin.py."""
        with self._lock:
            if self._thread is None or self.signing_in:
                return
            self._sign_in_network = networks.current()
            self._sign_in_link = networks.link()
            self._sign_in = signin.SignIn(lambda: secure_dns_works(doh_url),
                                          self._sign_in_over, expected)
            self.log_q.put(events.make("sign_in"))
            self._sign_in.start()

    def end_sign_in(self, outcome=signin.ENDED):
        sign_in = self._sign_in
        if sign_in is not None:
            sign_in.end(outcome)

    def forget_sign_in(self):
        """The network has newly asked for a sign-in: an earlier one is over."""
        if not self.signing_in:
            self._sign_in = None

    def _sign_in_over(self, outcome):
        # Nothing learned about the network before the sign-in holds after it.
        clear_caches()
        learned.shared().forget_failures()
        if outcome == signin.STOPPED:
            return
        self.log_q.put(events.make({signin.ONLINE: "sign_in_online",
                                    signin.TIMED_OUT: "sign_in_too_long"}.get(
                                        outcome, "sign_in_over")))

    def skips(self, host):
        return skiplist.matches(host, self.skip)

    def stop(self):
        """End the session, if there is one, and always restore the system
        proxy. Idempotent: on a never-started or already-stopped server it is
        a cheap no-op restore that logs nothing."""
        with self._lock:
            thread = self._thread
            if thread is not None:
                self._stop.set()
                if self._sock:
                    # close() alone leaves accept() waiting for up to a second.
                    try: self._sock.shutdown(socket.SHUT_RDWR)
                    except OSError: pass
                    try: self._sock.close()
                    except OSError: pass
                self._thread = None
                self._sock = None
            conns = self._conns

        self.end_sign_in(signin.STOPPED)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        conns.close_all()
        close_idle()
        # Undo our own change from the durable baseline and clear it. If the
        # user changed the proxy while we ran, restore backs off and leaves it;
        # a clean stop leaves no residue for the next launch either way.
        with self._sys_lock:
            result = proxy_restore()
        if result == "kept":
            self.log_q.put(events.make("kept"))
        elif thread is not None or result == "restored":
            self.log_q.put(events.make("stopped"))

    # ── Accept loop ──────────────────────────────────────────────────────────
    def _run(self, frag, use_doh, doh_url=None, fallback=False, method=0):
        sock = self._sock
        conns = self._conns
        # Cap concurrent handler threads so a connection burst can't exhaust
        # the OS thread limit and crash the accept loop. A slot is taken
        # BEFORE accept(): over the cap the loop simply stops accepting and
        # clients wait in the kernel backlog until a handler finishes.
        # Accepting and closing them instead would create connection failures
        # while the server remains unable to accept more work.
        conn_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

        def _handle(client):
            mine = []

            def track(sock):
                mine.append(sock)
                conns.add(sock)

            conns.opened(client, mine)
            try:
                track(client)
                handle_client(client, use_doh, frag, self.log_q,
                              listen_port=self.port, doh_url=doh_url,
                              fallback=fallback, shape=method,
                              track=track, skip=self.skips,
                              network_dns=self._network_dns_allowed)
            finally:
                conns.discard(*mine)
                conns.finished(client)
                conn_slots.release()

        # When the current run of back-to-back transient errors began; None
        # while accept() is healthy. Waiting for a slot never counts towards
        # it: the loop only waits after a successful accept took the last
        # slot (which ends any run), and every error hands its slot straight
        # back, so a run never has to wait.
        first_transient = None
        last_limit_warning = None
        try:
            while not self._stop.is_set():
                if not conn_slots.acquire(blocking=False):
                    ended = _is_waiting(sock) and conns.close_idlest()
                    if ended:
                        self.log_q.put(("DEBUG", "Connection limit: ended an idle "
                                                 "connection to make room"))
                    if ended and conn_slots.acquire(timeout=_SLOT_WAIT):
                        conn_slots.release()
                        continue
                    now = time.monotonic()
                    if (last_limit_warning is None
                            or now - last_limit_warning >= _LIMIT_WARNING_INTERVAL):
                        last_limit_warning = now
                        self.log_q.put(events.make("limit", limit=MAX_CONNECTIONS))
                    if not conn_slots.acquire(timeout=_SLOT_WAIT):
                        continue  # re-check the stop event, then wait again
                try:
                    client, _ = sock.accept()
                except socket.timeout:
                    conn_slots.release()
                    # A quiet second: nothing waiting and nothing failing, so
                    # any earlier transient trouble is over.
                    first_transient = None
                    continue
                except OSError as e:
                    conn_slots.release()
                    if self._stop.is_set():
                        break  # stop() closed the socket: a normal end
                    if _is_transient_accept_error(e):
                        now = time.monotonic()
                        if first_transient is None:
                            first_transient = now
                        if now - first_transient < _TRANSIENT_FAILURE_BUDGET:
                            self.log_q.put(("DEBUG",
                                f"accept: transient error {_err_code(e)}, continuing"))
                            time.sleep(_TRANSIENT_BACKOFF)
                            continue
                    self._fail_safe(e, sock)
                    break
                first_transient = None
                try:
                    threading.Thread(target=_handle, args=(client,), daemon=True).start()
                except RuntimeError:
                    conn_slots.release()
                    try: client.close()
                    except OSError: pass
        except Exception as e:
            # Whatever else ends the loop must not strand the proxy either.
            if not self._stop.is_set():
                self._fail_safe(e, sock)

    def _fail_safe(self, exc, sock):
        """The accept loop died on its own: end the session the way Stop
        would, from the accept thread.

        Closes the listening socket so clients fail fast instead of hanging
        in its backlog, puts the system proxy back, and flags the UI to show
        "Stopped". It never calls stop(), which joins this very thread, and
        never raises. If the session is no longer the one this loop served
        (a Stop or a new Start got there first), they own the teardown and
        nothing is done here. _lock is held throughout, so a new Start waits
        until this session is fully torn down and restored.
        """
        try:
            with self._lock:
                if sock is None or self._sock is not sock:
                    return
                self.log_q.put(events.make("crashed"))
                self.log_q.put(("DEBUG", f"accept loop ended by {exc!r}"))
                try: sock.close()
                except Exception: pass
                self._sock = None
                self._thread = None   # the session is over
                self._conns.close_all()
                close_idle()
                with self._sys_lock:
                    try:
                        result = proxy_restore()
                    except Exception:
                        result = None
                if result == "restored":
                    self.log_q.put(events.make("restored_after_crash"))
                elif result == "kept":
                    self.log_q.put(events.make("kept"))
                self.end_sign_in(signin.STOPPED)
                self._unexpected_stop.set()
        except Exception:
            pass

    def take_unexpected_stop(self):
        """True once after the fail-safe ended a session, then False again.
        Polled by the UI on its own thread."""
        if self._unexpected_stop.is_set():
            self._unexpected_stop.clear()
            return True
        return False

    @property
    def connections(self):
        """(open now, total) connections of the current or last session."""
        return self._conns.active, self._conns.total

    @property
    def has_session(self):
        """True from Start until Stop or the fail-safe ends the session, even
        if the accept thread has already died: that is what Stop must undo."""
        return self._thread is not None

    @property
    def running(self):
        return bool(self._thread and self._thread.is_alive())

"""Following the network: sign-in pages, changes, and who holds the proxy setting."""
from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, Gtk  # noqa: E402

from helloshard import signin  # noqa: E402
from helloshard.dns_state import clear_caches, secure_dns_failures  # noqa: E402
from helloshard.i18n import _  # noqa: E402
from helloshard.widgets import ON  # noqa: E402


# Failed secure lookups in a row before saying that secure DNS is blocked.
DNS_FAILURES_TO_WARN = 3


def _system_proxy_settings():
    """(proxy, http, https) Gio.Settings, or None where the schemas are missing.
    Gio.Settings aborts the whole process on an unknown schema."""
    source = Gio.SettingsSchemaSource.get_default()
    root = "org.gnome.system.proxy"
    names = (root, f"{root}.http", f"{root}.https")
    if source is None or any(source.lookup(name, True) is None for name in names):
        return None
    return tuple(Gio.Settings.new(name) for name in names)


class NetworkWatch:
    """Part of Window; see ui.py."""

    def _watch_dns(self):
        blocked = secure_dns_failures() >= DNS_FAILURES_TO_WARN
        if blocked != self._dns_blocked:
            self._dns_blocked = blocked
            self._refresh_banner()

    @staticmethod
    def _sign_in_reported():
        return (Gio.NetworkMonitor.get_default().get_connectivity()
                == Gio.NetworkConnectivity.PORTAL)

    def _sign_in_blocked(self):
        """Whether the network's sign-in page cannot open because of secure DNS."""
        return (self.state == ON and self.running_with is not None
                and self.running_with.secure and self._needs_sign_in
                and not self._signing_in
                and (self._dns_blocked or not self.proxy.signed_in))

    def _watch_sign_in(self):
        """Follow the desktop's word on the network, and the proxy's."""
        needed, before = self._sign_in_reported(), self._needs_sign_in
        self._needs_sign_in = needed
        if needed and not before:
            self.proxy.forget_sign_in()
        elif before and not needed:
            self.proxy.end_sign_in(signin.ONLINE)
        active = self.proxy.signing_in
        if (needed, active) != (before, self._signing_in):
            self._signing_in = active
            self._refresh_settings_ui()
        self._notify_sign_in()

    def _notify_sign_in(self):
        """GNOME's own notice opens the page in the browser, where it fails. So
        say what to do, unless the window already shows it."""
        blocked = self._sign_in_blocked()
        if blocked == self._sign_in_notified:
            return
        self._sign_in_notified = blocked
        app = self.get_application()
        if not blocked:
            app.withdraw_notification("sign-in")
        elif not self.is_active():
            note = Gio.Notification.new(_("This network wants you to sign in"))
            note.set_body(_("Its sign-in page cannot open over secure DNS. "
                            "Open it from HelloShard."))
            note.set_default_action("app.sign-in")
            note.add_button(_("Sign In…"), "app.sign-in")
            app.send_notification("sign-in", note)

    def sign_in(self):
        if self.get_visible_dialog() is not None:
            return
        session = self.running_with
        if self.state != ON or not session.secure or self._signing_in:
            self._open_sign_in_page()       # nothing stands in its way
            return
        dialog = Adw.AlertDialog(
            heading=_("Turn off secure DNS to sign in?"),
            body=_("The sign-in page of a Wi-Fi network usually cannot open over "
                   "secure DNS. Until you are online, the network can see which "
                   "sites your apps look up. Secure DNS turns back on when you sign "
                   "in, when your computer wakes up or after ten minutes, whichever comes first."))
        dialog.add_response("cancel", _("_Cancel"))
        dialog.add_response("open", _("_Open Sign-In Page"))
        dialog.set_response_appearance("open", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("open")
        dialog.set_close_response("cancel")

        def answered(_dialog, response):
            if response != "open":
                return
            if self.state == ON and self.running_with == session:
                self.proxy.begin_sign_in(session.url or None, self._needs_sign_in)
                self._watch_sign_in()
            self._open_sign_in_page()

        dialog.connect("response", answered)
        dialog.present(self)

    def _open_sign_in_page(self):
        Gtk.UriLauncher.new(signin.PAGE).launch(self, None, None)

    def _watch_system_proxy(self):
        self._system_proxy = _system_proxy_settings()
        for settings in self._system_proxy or ():
            settings.connect("changed", lambda *_args: self._refresh_banner())

    def _proxy_taken_over(self):
        if not self._system_proxy:
            return False
        root, http, https = self._system_proxy
        return (root.get_string("mode") != "manual"
                or any(item.get_string("host") != "127.0.0.1"
                       or item.get_int("port") != self.proxy.port for item in (http, https)))

    def _network_changed(self, *_args, resumed=False):
        clear_caches(resume_only=resumed)
        self.proxy.network_changed(resumed)
        self._watch_dns()
        self._watch_sign_in()

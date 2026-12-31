"""The Settings page, the welcome that offers some of it, and saving it all."""
from __future__ import annotations

import os
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, GObject, Gtk  # noqa: E402

from helloshard import autostart, i18n, learned, shaping, updates  # noqa: E402
from helloshard.dns_secure import resolver_authority, validate_custom_doh_url  # noqa: E402
from helloshard.i18n import _, ngettext  # noqa: E402
from helloshard.linuxprefs import save_custom_doh_url, save_language  # noqa: E402
from helloshard.linuxsettings import save_linux_settings  # noqa: E402
from helloshard.settings import (  # noqa: E402
    default_settings, FRAGMENT_MAX, FRAGMENT_MIN, PORT_MAX, PORT_MIN)
from helloshard.widgets import mark_invalid, name_control, ON, pill, Session, STARTING, STOPPING  # noqa: E402


class SettingsPage:
    """Part of Window; see ui.py."""

    def _build_settings(self):
        page = Adw.PreferencesPage()

        group = Adw.PreferencesGroup(title=_("Connection"))
        finding = Adw.ActionRow(title=_("Find what works"), activatable=True,
                                action_name="win.find-what-works",
                                subtitle=_("Test a blocked site with every method"))
        finding.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        self.set_method = Adw.ComboRow(
            title=_("Method"), use_subtitle=True,
            model=Gtk.StringList.new([shaping.title(m) for m in range(len(shaping.METHODS))]))
        self.set_frag = Adw.SpinRow.new_with_range(FRAGMENT_MIN, FRAGMENT_MAX, 1)
        self.set_frag.set_title(_("Piece size"))
        self.set_frag.set_subtitle(_("Bytes per piece. Smaller is harder to read, "
                                     "larger is faster"))
        self.set_learned = Adw.ActionRow(title=_("Remembered sites"))
        self.forget = Gtk.Button(label=_("Forget"), valign=Gtk.Align.CENTER)
        self.forget.connect("clicked", self._forget_learned)
        self.set_learned.add_suffix(self.forget)
        learned.shared().listen(lambda: GLib.idle_add(self._refresh_learned))
        group.add(finding)
        group.add(self.set_method)
        self.method_note = Gtk.Label(xalign=0, wrap=True, margin_top=8, margin_start=12,
                                     css_classes=["caption"])
        group.add(self.method_note)
        page.add(group)

        group = Adw.PreferencesGroup()
        group.add(self.set_learned)
        page.add(group)
        page.add(self._build_apps_group())
        page.add(self._build_skip_group())

        advanced = Adw.PreferencesGroup(title=_("Advanced"))
        self.set_port = Adw.SpinRow.new_with_range(PORT_MIN, PORT_MAX, 1)
        self.set_port.set_title(_("Port"))
        self.set_port.set_subtitle(_("Change only if another app already uses it"))
        advanced.add(self.set_frag)
        advanced.add(self.set_port)

        group = Adw.PreferencesGroup(
            title=_("DNS"),
            description=_("Secure DNS encrypts site lookups, so your network cannot "
                          "read or alter them."))
        self.set_doh = Adw.SwitchRow(title=_("Secure DNS"),
                                     subtitle=_("Look up sites over HTTPS"))
        self.set_url = Adw.EntryRow(title=_("Custom resolver URL (optional)"),
                                    input_purpose=Gtk.InputPurpose.URL)
        self.url_note = Gtk.Label(xalign=0, wrap=True, margin_top=8, margin_start=12,
                                  css_classes=["caption", "dim-label"])
        self.set_fallback = Adw.SwitchRow(
            title=_("Allow ordinary DNS as a backup"),
            subtitle=_("If secure DNS fails, sites still load, but your network "
                       "can read and alter lookups"))
        group.add(self.set_doh)
        group.add(self.set_fallback)
        group.add(self.set_url)
        group.add(self.url_note)
        page.add(group)

        group = Adw.PreferencesGroup(title=_("App"))
        self.set_login = self._login_row()
        self.set_updates = self._updates_row()
        self.set_language = self._language_row()
        group.add(self.set_login)
        group.add(self.set_updates)
        group.add(self.set_language)
        self.language_note = Gtk.Label(label=_("Used when HelloShard opens again"),
                                       xalign=0, wrap=True, visible=False, margin_top=8,
                                       margin_start=12, css_classes=["caption"])
        group.add(self.language_note)
        page.add(group)

        page.add(advanced)

        group = Adw.PreferencesGroup(title=_("Troubleshooting"))
        self.set_verbose = Adw.SwitchRow(
            title=_("Detailed activity"),
            subtitle=_("Show every internal event in the activity log"))
        group.add(self.set_verbose)
        copy = Gtk.Button(icon_name="edit-copy-symbolic", valign=Gtk.Align.CENTER,
                          tooltip_text=_("Copy Diagnostics"), css_classes=["flat"])
        copy.connect("clicked", self._copy_diagnostics)
        report = Adw.ActionRow(title=_("Copy diagnostics"), activatable_widget=copy,
                               subtitle=_("Details for a bug report, without any "
                                          "sites you visited"))
        report.add_suffix(name_control(copy))
        group.add(report)
        page.add(group)

        group = Adw.PreferencesGroup()
        reset = pill(_("Reset to Defaults"))
        reset.connect("clicked", lambda *_args: self._reset_settings())
        group.add(reset)
        page.add(group)

        for row, prop in ((self.set_method, "selected"), (self.set_frag, "value"), (self.set_port, "value"),
                          (self.set_doh, "active"), (self.set_verbose, "active"),
                          (self.set_fallback, "active"),
                          (self.set_updates, "active"), (self.set_url, "text"),
                          (self.set_skip_local, "active")):
            row.connect(f"notify::{prop}", lambda *_args: self._settings_edited())
        return page

    def _language_row(self):
        self.languages = [""] + i18n.available()
        names = [_("Same as the system")] + [i18n.NAMES.get(code, code)
                                              for code in self.languages[1:]]
        row = Adw.ComboRow(title=_("Language"), use_subtitle=True, model=Gtk.StringList.new(names))
        self._language_shown = i18n.chosen_language()
        row.set_selected(self.languages.index(self._language_shown))
        row.connect("notify::selected", self._on_language)
        return row

    def _on_language(self, row, *_args):
        language = self.languages[row.get_selected()]
        try:
            save_language(language)
        except OSError as exc:
            self._toast(_("Could not save the language: {reason}").format(reason=exc.strerror))
            return
        self.language_note.set_visible(language != self._language_shown)
        if language == self._language_shown:
            return
        toast = Adw.Toast(title=_("The new language is used when HelloShard opens again"),
                          button_label=_("Restart Now"), timeout=8)
        toast.connect("button-clicked", lambda *_args: self.restart_app())
        self.toasts.add_toast(toast)

    def restart_app(self):
        """Open HelloShard again, in the chosen language. The proxy is turned
        off first, so GNOME's settings are put back, and on again after."""
        if self.state in (STARTING, STOPPING):
            return
        turn_on = self.state == ON
        self._save_settings(quiet=True)

        def again(ok=True):
            if not ok:
                self.present()
                return
            args = [a for a in sys.orig_argv
                    if a not in ("--background", "--login", "--turn-on")]
            if turn_on:
                args.append("--turn-on")
            sys.stdout.flush()
            sys.stderr.flush()
            # Without the language set at this start, which would outlive a
            # change back to the system's.
            os.execve(sys.executable, args, i18n.environment_for_others(os.environ))

        if turn_on:
            self.stop(then=again)
        else:
            again()

    def _login_row(self):
        row = Adw.SwitchRow(title=_("Turn on at login"), active=autostart.is_enabled(),
                            subtitle=_("Starts the proxy in the background"))
        row.connect("notify::active", self._login_changed)
        return row

    @staticmethod
    def _updates_text():
        return _("Checks GitHub at startup and every 24 hours while running")

    def _updates_row(self):
        # Flathub brings updates itself, through GNOME Software.
        return Adw.SwitchRow(title=_("Check for updates"),
                             subtitle=self._updates_text(),
                             visible=not updates.from_flathub())

    def _login_changed(self, row, *_args):
        try:
            autostart.set_enabled(row.get_active(), self._login_denied)
            self._login_entry_asked = True
        except OSError as exc:
            self._toast(_("Could not change this: {error}").format(error=exc))

    def _login_denied(self, reason):
        self._log("login_entry_failed", error=reason)
        self._toast(_("HelloShard is not allowed to start at login. You can allow "
                      "it in GNOME Settings, under Apps."), seconds=8)

    def _ask_for_login_entry(self):
        """Flatpak: the login entry also puts back settings after a crash, so
        ask for it the first time the proxy runs, not only for the switch."""
        if autostart.in_flatpak() and not self._login_entry_asked:
            self._login_entry_asked = True
            try:
                autostart.request_login_entry(
                    lambda reason: self._log("login_entry_failed", error=reason))
            except OSError as exc:
                self._log("login_entry_failed", error=exc)

    def show_welcome(self):
        """Once, before anything else. Nothing is turned on by itself."""
        page = Adw.StatusPage(icon_name="helloshard", title=_("Welcome to HelloShard"),
                              description=_("Opens sites that your network blocks by "
                                            "name, with one button."))
        group = Adw.PreferencesGroup()
        for icon, title, subtitle in (
                ("security-high-symbolic", _("Private lookups"),
                 _("Site lookups are encrypted. If that gets blocked, sites stop "
                   "loading unless you allow ordinary DNS in Settings.")),
                ("dialog-information-symbolic", _("Not a VPN"),
                 _("It does not hide your IP address, and some filters will still "
                   "block you."))):
            row = Adw.ActionRow(title=title, subtitle=subtitle)
            row.add_prefix(Gtk.Image(icon_name=icon))
            group.add(row)
        login = self._login_row()
        login.bind_property("active", self.set_login, "active",
                            GObject.BindingFlags.DEFAULT)
        check = self._updates_row()
        check.set_active(self.set_updates.get_active())
        check.bind_property("active", self.set_updates, "active",
                            GObject.BindingFlags.DEFAULT)
        group.add(login)
        group.add(check)
        begin = Gtk.Button(label=_("Get Started"), halign=Gtk.Align.CENTER,
                           css_classes=["pill", "suggested-action"])
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24)
        box.append(group)
        box.append(begin)
        page.set_child(box)
        page.add_css_class("compact")
        dialog = Adw.Dialog(title=_("Welcome"), child=page, content_width=460,
                            content_height=600, default_widget=begin)
        begin.connect("clicked", lambda *_args: dialog.close())

        def closed(*_args):
            self.settings["welcomed"] = True
            self._save_settings()

        dialog.connect("closed", closed)
        dialog.present(self)

    def _load_settings_into_rows(self):
        self._loading = True
        self.set_port.set_value(self.settings["port"])
        self.set_frag.set_value(self.settings["fragment"])
        self.set_method.set_selected(self.settings["method"])
        self.set_doh.set_active(not self.settings["no_doh"])
        self.set_verbose.set_active(self.settings["verbose"])
        self.set_fallback.set_active(self.settings["dns_fallback"])
        self.set_updates.set_active(self.settings["check_updates"])
        self.set_skip_local.set_active(self.settings["skip_local"])
        self.set_url.set_text(self.doh_url)
        self._loading = False
        self._refresh_settings_ui()

    def _settings_edited(self):
        if self._loading:
            return
        self.settings = {
            **self.settings,
            "port": int(self.set_port.get_value()),
            "fragment": int(self.set_frag.get_value()),
            "method": self.set_method.get_selected(),
            "no_doh": not self.set_doh.get_active(),
            "verbose": self.set_verbose.get_active(),
            "dns_fallback": self.set_fallback.get_active(),
            "check_updates": self.set_updates.get_active(),
            "skip_local": self.set_skip_local.get_active(),
        }
        self.doh_url = self.set_url.get_text().strip()
        self._refresh_settings_ui()
        if self._saving:
            GLib.source_remove(self._saving)
        self._saving = GLib.timeout_add(400, self._save_settings)

    def _save_settings(self, quiet=False):
        if self._saving:
            GLib.source_remove(self._saving)
            self._saving = 0
        ok = save_linux_settings(self.settings)
        # A half-typed URL is never stored; the last good one is kept.
        if self._url_error() is None:
            try:
                save_custom_doh_url(self.doh_url)
            except OSError:
                ok = False
        if not ok and not quiet:
            self._toast(_("Could not save your settings"))
        return GLib.SOURCE_REMOVE

    def _reset_settings(self):
        before = self.settings, self.doh_url
        self.settings, self.doh_url = {**default_settings(), "welcomed": True}, ""
        self._load_settings_into_rows()
        self._settings_edited()
        toast = Adw.Toast(title=_("Settings reset"), button_label=_("Undo"))
        toast.connect("button-clicked", lambda *_args: self._undo_reset(*before))
        self.toasts.add_toast(toast)

    def _undo_reset(self, settings, doh_url):
        self.settings, self.doh_url = settings, doh_url
        self._load_settings_into_rows()
        self._settings_edited()

    def _url_error(self):
        try:
            validate_custom_doh_url(self.doh_url)
        except ValueError as exc:
            return str(exc)
        return None

    def _refresh_learned(self):
        count = len(learned.shared())
        self.set_learned.set_subtitle(
            ngettext("{count} site needs a method other than Name split",
                     "{count} sites need a method other than Name split", count).format(
                count=count) if count
            else _("None yet. Sites that need another method are kept on this computer"))
        self.forget.set_sensitive(bool(count))
        return False

    def _forget_learned(self, *_args):
        learned.shared().forget_all()
        self._toast(_("Remembered sites forgotten"))

    def _session_settings(self):
        """The settings a session depends on; verbose applies immediately."""
        secure = not self.settings["no_doh"]
        return Session(self.settings["port"], self.settings["fragment"],
                       self.settings["method"], secure,
                       self.doh_url if secure else "",
                       secure and not self.doh_url and self.settings["dns_fallback"])

    def _refresh_settings_ui(self):
        secure = not self.settings["no_doh"]
        error = self._url_error() if secure else None
        self.set_url.set_sensitive(secure)
        self.set_fallback.set_sensitive(secure and not self.doh_url)
        method = self.settings["method"]
        self.set_frag.set_visible(method in shaping.SHOWS_PIECE_SIZE)
        self.method_note.set_label(shaping.explanation(method))
        self.set_learned.set_visible(method == shaping.AUTO)
        self._refresh_learned()
        self._apply_skip()
        mark_invalid(self.set_url, bool(error))
        (self.url_note.add_css_class if error else self.url_note.remove_css_class)("error")
        (self.url_note.remove_css_class if error
         else self.url_note.add_css_class)("dim-label")
        self.url_note.set_label(
            error or _("Leave blank to use the built-in secure DNS servers."))

        port, frag, method, secure, url, fallback = (self.running_with
                                                     or self._session_settings())
        self.row_address.set_subtitle(f"127.0.0.1:{port}")
        self.row_frag.set_subtitle(shaping.describe(method, frag))
        self.row_dns.set_subtitle(
            _("Ordinary, until you are signed in") if self._signing_in
            else _("System DNS") if not secure
            else _("Secure, {resolver}").format(
                resolver=resolver_authority(url) or _("custom")) if url
            else _("Secure, ordinary DNS as backup") if fallback else _("Secure"))
        self._refresh_banner()

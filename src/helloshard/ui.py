"""GTK 4 / libadwaita interface for the HelloShard GNOME proxy."""
from __future__ import annotations

import atexit
import errno
import os
import locale
import re
import signal
import sys
import threading
import time
from collections import Counter, namedtuple

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango  # noqa: E402

from helloshard import APP_ID, REPOSITORY, __version__  # noqa: E402
from helloshard import (  # noqa: E402
    apps, autostart, diagnostics, finder, learned, networks, problems, shaping, signin, skiplist,
    updates)
from helloshard import i18n  # noqa: E402
from helloshard.i18n import _, ngettext  # noqa: E402
from helloshard.dns import (  # noqa: E402
    clear_caches, resolver_authority, secure_dns_failures, validate_custom_doh_url)
from helloshard.linuxprefs import (  # noqa: E402
    load_custom_doh_url, save_custom_doh_url, save_language)
from helloshard.linuxproxy import acquire_app_lock  # noqa: E402
from helloshard.linuxsettings import load_linux_settings, save_linux_settings  # noqa: E402
from helloshard.activity import LOG_MAX_ENTRIES  # noqa: E402
from helloshard.logformat import friendly_format  # noqa: E402
from helloshard.resources import ICON_DIR, STYLE_PATH  # noqa: E402
from helloshard.server import ProxyServer  # noqa: E402
from helloshard.settings import (  # noqa: E402
    FRAGMENT_MAX, FRAGMENT_MIN, PORT_MAX, PORT_MIN, default_settings,
)

# One tick handles at most this many queued events, and the list keeps only
# the newest entries, so a long or busy session stays responsive.
LOG_DRAIN_PER_TICK = 500
TICK_MS = 200
UPDATE_CHECK_SECONDS = 24 * 60 * 60
# Failed secure lookups in a row before saying that secure DNS is blocked.
DNS_FAILURES_TO_WARN = 3

DEFAULT_WIDTH = 560
NARROW_BELOW = 520        # pixels; more where page names are longer
HEADER_EXTRAS = 160       # the menu and window buttons beside the page names

# What a session depends on. Verbose logging applies at once instead.
Session = namedtuple("Session", "port fragment method secure url fallback")

OFF, STARTING, ON, STOPPING = "off", "starting", "on", "stopping"

_LEVEL_ICONS = {
    "OK": ("object-select-symbolic", "success"),
    "CONN": ("network-transmit-receive-symbolic", "accent"),
    "WARNING": ("dialog-warning-symbolic", "warning"),
    "ERROR": ("dialog-error-symbolic", "error"),
}
_DEFAULT_ICON = ("dialog-information-symbolic", "dim-label")


def _name_control(widget, name=None):
    """Give icon controls a name independent of hover help."""
    widget.update_property([Gtk.AccessibleProperty.LABEL], [name or widget.get_tooltip_text()])
    return widget


def _pill(title, **kwargs):
    """A translated action must fit even when another page is visible."""
    label = Gtk.Label(label=title, wrap=True, justify=Gtk.Justification.CENTER,
                      wrap_mode=Pango.WrapMode.WORD_CHAR)
    return _name_control(Gtk.Button(child=label, halign=Gtk.Align.CENTER,
                                    css_classes=["pill"], **kwargs), title)


def format_uptime(seconds):
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}:{minutes:02}:{secs:02}" if hours else f"{minutes}:{secs:02}"


def describe_start_error(exc, port):
    """A start failure in words that say what to do about it."""
    code = getattr(exc, "errno", None)
    if code == errno.EADDRINUSE:
        return _("Port {port} is already in use. Choose another in Settings.").format(
            port=port)
    if code == errno.EACCES:
        return _("Port {port} is not allowed. Choose one above 1024 in Settings.").format(
            port=port)
    return str(exc)


def _system_proxy_settings():
    """(proxy, http, https) Gio.Settings, or None where the schemas are missing.
    Gio.Settings aborts the whole process on an unknown schema."""
    source = Gio.SettingsSchemaSource.get_default()
    root = "org.gnome.system.proxy"
    names = (root, f"{root}.http", f"{root}.https")
    if source is None or any(source.lookup(name, True) is None for name in names):
        return None
    return tuple(Gio.Settings.new(name) for name in names)


class LogEntry(GObject.Object):
    def __init__(self, level, text, count=1):
        super().__init__()
        self.level = level
        self.text = text
        self.count = count
        self.time = time.strftime("%H:%M:%S")


class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="HelloShard",
                         default_width=DEFAULT_WIDTH, default_height=720,
                         width_request=360, height_request=420)
        self.proxy = app.proxy
        self.state = OFF
        self.running_with = None      # settings the current session started with
        self.restore_failed = False
        self._login_entry_asked = False
        self._loading = True          # ignore row changes until set up
        self._saving = 0
        self._busy_thread = None
        self._after_stop = None
        self._close_prompt = None
        self._dns_blocked = False
        self._needs_sign_in = False   # the desktop reports a sign-in page
        self._signing_in = False
        self._sign_in_notified = False
        self.new_version = None
        self._update_check_failed = False
        self.problems_seen = Counter()

        self.settings = load_linux_settings() or default_settings()
        self.doh_url = load_custom_doh_url()
        self.skip_sites = skiplist.load()
        self._skip_applied = None

        self._build()
        self.set_default_size(max(DEFAULT_WIDTH, self.narrow_below + 40), 720)
        self._load_settings_into_rows()
        self._set_state(OFF)

        self._watch_system_proxy()
        self._watch_sign_in()
        self._sleep_offset = networks.suspended_seconds()
        monitor = Gio.NetworkMonitor.get_default()
        handler = monitor.connect("network-changed", self._network_changed)
        app.connect("shutdown", lambda *_args: monitor.disconnect(handler))
        GLib.timeout_add(TICK_MS, self._tick)
        GLib.timeout_add_seconds(5, lambda: (self._check_updates(),
                                             GLib.SOURCE_REMOVE)[1])
        GLib.timeout_add_seconds(UPDATE_CHECK_SECONDS,
                                 lambda: (self._check_updates(),
                                          GLib.SOURCE_CONTINUE)[1])
        self.connect("close-request", self._on_close_request)

    # ── Layout ───────────────────────────────────────────────────────────────
    def _build(self):
        self.stack = Adw.ViewStack()
        for name, title, icon, page in (
                ("home", _("Home"), "go-home-symbolic", self._build_home()),
                ("activity", _("Activity"), "view-list-symbolic", self._build_activity()),
                ("settings", _("Settings"), "preferences-system-symbolic",
                 self._build_settings())):
            self.stack.add_titled_with_icon(page, name, title, icon)

        switcher = Adw.ViewSwitcher(stack=self.stack,
                                    policy=Adw.ViewSwitcherPolicy.WIDE)
        narrow_title = Adw.WindowTitle(title="HelloShard")
        header = Adw.HeaderBar(title_widget=switcher)
        menu = Gio.Menu()
        menu.append(_("Keep Running in Background"), "win.hide")
        menu.append(_("Sign In to Wi-Fi…"), "win.sign-in")
        menu.append(_("Keyboard Shortcuts"), "win.shortcuts")
        menu.append(_("About HelloShard"), "app.about")
        menu.append(_("Quit"), "app.quit")
        menu_button = Gtk.MenuButton(icon_name="open-menu-symbolic", primary=True,
                                     menu_model=menu, tooltip_text=_("Main Menu"))
        header.pack_end(_name_control(menu_button))

        self.banner = Adw.Banner()
        self.banner.connect("button-clicked", lambda *_args: self._banner_action())
        self._banner_action = lambda: None

        bottom = Adw.ViewSwitcherBar(stack=self.stack)
        view = Adw.ToolbarView(content=self.stack)
        view.add_top_bar(header)
        view.add_top_bar(self.banner)
        view.add_bottom_bar(bottom)
        self.toasts = Adw.ToastOverlay(child=view)
        self.set_content(self.toasts)

        # Below this width the page names move to a bar at the bottom. It
        # depends on how long the names are in the user's language, and leaves
        # room for the menu and window buttons beside them.
        names = switcher.measure(Gtk.Orientation.HORIZONTAL, -1)[1]
        self.narrow_below = max(NARROW_BELOW, names + HEADER_EXTRAS)
        narrow = Adw.Breakpoint.new(Adw.BreakpointCondition.parse(
            f"max-width: {self.narrow_below}px"))

        def compact(enabled):
            header.set_title_widget(narrow_title if enabled else switcher)
            bottom.set_reveal(enabled)
            self._compact_stats(enabled)

        narrow.connect("apply", lambda *_args: compact(True))
        narrow.connect("unapply", lambda *_args: compact(False))
        self.add_breakpoint(narrow)

        for name, handler in (("toggle", self._on_toggle), ("find", self._on_find),
                              ("find-what-works", self.find_what_works),
                              ("shortcuts", self._show_shortcuts),
                              ("sign-in", self.sign_in),
                              ("hide", self._hide_in_background)):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", lambda _a, _p, h=handler: h())
            self.add_action(action)
        skip = Gio.SimpleAction.new("skip-site", GLib.VariantType.new("s"))
        skip.connect("activate", lambda _a, p: self.skip_site(p.get_string()))
        self.add_action(skip)
        test = Gio.SimpleAction.new("test-site", GLib.VariantType.new("s"))
        test.connect("activate", lambda _a, p: self.find_what_works(p.get_string()))
        self.add_action(test)
        page = Gio.SimpleAction.new("page", GLib.VariantType.new("s"))
        page.connect("activate",
                     lambda _a, p: self.stack.set_visible_child_name(p.get_string()))
        self.add_action(page)

    def _hide_in_background(self):
        if self.state == ON and self.get_visible_dialog() is None:
            self.set_visible(False)

    def _show_shortcuts(self):
        if self.get_visible_dialog() is not None:
            return
        group = Adw.PreferencesGroup()
        for action, title in (
                ("win.toggle", _("Turn proxy on or off")),
                ("win.find", _("Search activity")),
                ("win.find-what-works", _("Find What Works")),
                ("win.page::home", _("Home")),
                ("win.page::activity", _("Activity")),
                ("win.page::settings", _("Settings")),
                ("win.shortcuts", _("Keyboard Shortcuts")),
                ("win.hide", _("Keep Running in Background")),
                ("window.close", _("Close window")),
                ("app.quit", _("Quit"))):
            keys = self.get_application().get_accels_for_action(action)
            if keys:
                valid, key, mods = Gtk.accelerator_parse(keys[0])
                if valid:
                    row = Adw.ActionRow(title=title)
                    row.add_suffix(Gtk.Label(label=Gtk.accelerator_get_label(key, mods),
                                            css_classes=["numeric"]))
                    group.add(row)
        page = Adw.PreferencesPage()
        page.add(group)
        view = Adw.ToolbarView(content=page)
        view.add_top_bar(Adw.HeaderBar())
        dialog = Adw.Dialog(title=_("Keyboard Shortcuts"), child=view,
                            content_width=420, content_height=580)
        dialog.present(self)

    def _build_home(self):
        self.power_icon = Gtk.Image(icon_name="system-shutdown-symbolic")
        self.power_spinner = Gtk.Spinner(width_request=48, height_request=48,
                                         halign=Gtk.Align.CENTER,
                                         valign=Gtk.Align.CENTER)
        self.power_stack = Gtk.Stack()
        self.power_stack.add_named(self.power_icon, "icon")
        self.power_stack.add_named(self.power_spinner, "busy")
        self.power = Gtk.Button(child=self.power_stack, halign=Gtk.Align.CENTER,
                                action_name="win.toggle", margin_top=32,
                                margin_bottom=32, css_classes=["power"])

        self.status_title = Gtk.Label(accessible_role=Gtk.AccessibleRole.STATUS,
                                      css_classes=["title-1"], wrap=True,
                                      justify=Gtk.Justification.CENTER, wrap_mode=Pango.WrapMode.WORD_CHAR)
        self.status_text = Gtk.Label(wrap=True,
                                     justify=Gtk.Justification.CENTER)
        hero = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        hero.append(self.power)
        hero.append(self.status_title)
        hero.append(self.status_text)

        stats = Gtk.Box(spacing=12, homogeneous=True, margin_top=6)
        self.stat_uptime = self._stat(stats, _("Uptime"))
        self.stat_active = self._stat(stats, _("Open now"))
        self.stat_total = self._stat(stats, _("Connections"))
        self.stats = Gtk.Revealer(child=stats,
                                  transition_type=Gtk.RevealerTransitionType.SLIDE_DOWN)

        details = Adw.PreferencesGroup()
        self.row_address = Adw.ActionRow(title=_("Proxy address"),
                                         css_classes=["property"])
        copy = Gtk.Button(icon_name="edit-copy-symbolic", valign=Gtk.Align.CENTER,
                          tooltip_text=_("Copy Address"), css_classes=["flat"])
        copy.connect("clicked", self._copy_address)
        self.row_address.add_suffix(_name_control(copy))
        self.row_dns = self._link_row(_("DNS"))
        self.row_frag = self._link_row(_("Method"))
        for row in (self.row_address, self.row_dns, self.row_frag):
            details.add(row)

        find = _pill(_("Site Still Blocked?"), action_name="win.find-what-works")

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24,
                      margin_top=12, margin_bottom=24, margin_start=16, margin_end=16)
        for child in (hero, self.stats, details, find):
            box.append(child)
        return Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,
                                  child=Adw.Clamp(child=box, maximum_size=480))

    @staticmethod
    def _stat(parent, caption):
        value = Gtk.Label(css_classes=["title-2", "numeric"], wrap=True,
                          wrap_mode=Pango.WrapMode.CHAR)
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2,
                       css_classes=["card", "stat"])
        card.append(value)
        card.append(Gtk.Label(label=caption, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR,
                              justify=Gtk.Justification.CENTER, css_classes=["caption"]))
        parent.append(card)
        return value

    def _compact_stats(self, compact):
        horizontal, vertical = Gtk.Orientation.HORIZONTAL, Gtk.Orientation.VERTICAL
        self.stats.get_child().set_orientation(vertical if compact else horizontal)
        for value in (self.stat_uptime, self.stat_active, self.stat_total):
            card = value.get_parent()
            card.set_orientation(horizontal if compact else vertical)
            card.set_spacing(12 if compact else 2)
            value.set_hexpand(compact)
            value.set_xalign(0 if compact else 0.5)

    @staticmethod
    def _link_row(title):
        row = Adw.ActionRow(title=title, css_classes=["property"], activatable=True,
                            action_name="win.page",
                            action_target=GLib.Variant.new_string("settings"))
        row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        return row

    def _build_activity(self):
        self.log = Gio.ListStore(item_type=LogEntry)      # newest first
        self.log_filter = Gtk.CustomFilter.new(self._log_matches)
        self.log_view = Gtk.FilterListModel(model=self.log, filter=self.log_filter)
        self.log_view.connect("items-changed", lambda *_args: self._update_log_page())

        factory = Gtk.SignalListItemFactory()
        factory.connect("setup", self._setup_log_row)
        factory.connect("bind", self._bind_log_row)
        listing = Gtk.ListView(model=Gtk.NoSelection(model=self.log_view),
                               factory=factory, show_separators=True,
                               css_classes=["card"])
        listing.update_property([Gtk.AccessibleProperty.LABEL], [_("Activity log")])

        self.search = Gtk.SearchEntry(placeholder_text=_("Search activity"), hexpand=True)
        _name_control(self.search, _("Search activity"))
        self.search.connect("search-changed", lambda *_args: self._refilter())
        self.problems = Gtk.ToggleButton(icon_name="dialog-warning-symbolic",
                                         tooltip_text=_("Show Only Problems"))
        self.problems.connect("toggled", lambda *_args: self._refilter())
        copy = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text=_("Copy Log"))
        copy.connect("clicked", self._copy_log)
        clear = Gtk.Button(icon_name="user-trash-symbolic", tooltip_text=_("Clear Log"))
        clear.connect("clicked", lambda *_args: self.log.remove_all())
        tools = Gtk.Box(spacing=6)
        tools.append(self.search)
        for widget in (self.problems, copy, clear):
            tools.append(_name_control(widget))

        self.log_empty = Adw.StatusPage(icon_name="view-list-symbolic", vexpand=True)
        self.log_pages = Gtk.Stack(vexpand=True)
        self.log_pages.add_named(self.log_empty, "empty")
        self.log_pages.add_named(
            Gtk.ScrolledWindow(child=listing, hscrollbar_policy=Gtk.PolicyType.NEVER),
            "list")
        self._update_log_page()

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=12,
                      margin_bottom=16, margin_start=16, margin_end=16)
        box.append(tools)
        box.append(self.log_pages)
        return Adw.Clamp(child=box, maximum_size=760)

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
        report.add_suffix(_name_control(copy))
        group.add(report)
        page.add(group)

        group = Adw.PreferencesGroup()
        reset = _pill(_("Reset to Defaults"))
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

    # ── Language ─────────────────────────────────────────────────────────────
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

    # ── Sites that skip HelloShard ───────────────────────────────────────────
    def _build_skip_group(self):
        self.skip_group = Adw.PreferencesGroup(
            title=_("Sites That Skip HelloShard"),
            description=_("These open directly, as if HelloShard were off. Add sites "
                          "that do not work through it, or that you want to reach "
                          "directly. A site’s subdomains skip it too."))
        self.set_skip_local = Adw.SwitchRow(
            title=_("Local network"),
            subtitle=_("Your router, printers and other devices nearby"))
        self.skip_entry = Adw.EntryRow(title=_("Add a site, such as mybank.com"),
                                       show_apply_button=True,
                                       input_purpose=Gtk.InputPurpose.URL)
        self.skip_entry.connect("apply", self._on_skip_entry)
        self.skip_entry.connect("entry-activated", self._on_skip_entry)
        self.skip_group.add(self.set_skip_local)
        self.skip_group.add(self.skip_entry)
        self.skip_rows = []
        self._refresh_skip_rows()
        return self.skip_group

    def _refresh_skip_rows(self):
        for row in self.skip_rows:
            self.skip_group.remove(row)
        self.skip_rows = []
        for site in self.skip_sites:
            row = Adw.ActionRow(title=GLib.markup_escape_text(site))
            remove = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER,
                                tooltip_text=_("Remove"), css_classes=["flat"])
            remove.update_property([Gtk.AccessibleProperty.LABEL],
                                   [_("Remove {site}").format(site=site)])
            remove.connect("clicked", lambda _b, s=site: self.unskip_site(s))
            row.add_suffix(remove)
            self.skip_group.add(row)
            self.skip_rows.append(row)
        # The entry stays last.
        self.skip_group.remove(self.skip_entry)
        self.skip_group.add(self.skip_entry)

    def _on_skip_entry(self, *_args):
        if self.skip_site(self.skip_entry.get_text()):
            self.skip_entry.set_text("")
            self.skip_entry.remove_css_class("error")
        else:
            self.skip_entry.add_css_class("error")

    def skip_site(self, text):
        """Add a site to the list. False, with a message, if it cannot be."""
        site = skiplist.clean(text)
        if site is None:
            self._toast(_("Enter a site name, such as example.org, or an address"))
            return False
        if site in self.skip_sites:
            self._toast(_("{site} already skips HelloShard").format(site=site))
            return True
        if len(self.skip_sites) >= skiplist.MAX_SITES:
            self._toast(_("The list is full"))
            return False
        if not self._change_skip_sites(self.skip_sites + [site]):
            return False
        self._toast(_("{site} now skips HelloShard").format(site=site))
        return True

    def unskip_site(self, site):
        if not self._change_skip_sites([s for s in self.skip_sites if s != site]):
            return
        toast = Adw.Toast(title=GLib.markup_escape_text(
            _("{site} goes through HelloShard again").format(site=site)),
            button_label=_("Undo"))
        toast.connect("button-clicked", lambda *_args: self.skip_site(site))
        self.toasts.add_toast(toast)

    def _change_skip_sites(self, sites):
        """False, with a message, if the list could not be saved."""
        try:
            skiplist.save(sites)
        except OSError as exc:
            self._toast(_("Could not save the list: {reason}").format(reason=exc.strerror))
            return False
        self.skip_sites = sites
        self._refresh_skip_rows()
        self._apply_skip()
        return True

    def _apply_skip(self):
        """Hand the list to the proxy, and to GNOME while the proxy is on."""
        entries = tuple(skiplist.everything(self.skip_sites, self.settings["skip_local"]))
        if entries == self._skip_applied:
            return
        self._skip_applied = entries
        if not self.proxy.has_session:
            self.proxy.set_skip(entries)
            return

        def work():
            if not self.proxy.set_skip(entries):
                GLib.idle_add(self._toast, _("Another app changed GNOME’s proxy "
                                             "exceptions, so they were left alone"))
        threading.Thread(target=work, daemon=True).start()

    @staticmethod
    def _site_in(entry):
        """The site an Activity entry is about, or None."""
        for pattern in (r"^→\s+(\S+?)(?::\d+)?(?:\s+\(HTTP\))?$", r"^CONNECT\s+(\S+):\d+$",
                        r"^(?!Method: )(\S+): ", r"^Could not reach (\S+)$",
                        r"^No method gets through to (\S+)$"):
            found = re.match(pattern, entry.text.strip())
            if found:
                return skiplist.clean(found.group(1))
        return None

    # ── Apps that ignore the proxy ───────────────────────────────────────────
    def _build_apps_group(self):
        self.apps_group = Adw.PreferencesGroup(
            title=_("Apps That Ignore the Proxy"),
            description=_("Some apps, such as Steam, Discord or VS Code, do not use "
                          "GNOME’s proxy setting. Add them to get a version in your "
                          "apps menu that opens them through HelloShard. Close the "
                          "app first if it is already open."))
        self.app_rows = []
        if not apps.available():
            self.apps_group.add(Adw.ActionRow(
                title=_("Not available in the Flatpak"),
                subtitle=_("The sandbox cannot add apps to your menu. The deb can.")))
            return self.apps_group
        self.add_app_row = Adw.ActionRow(title=_("Add App…"), activatable=True)
        self.add_app_row.add_prefix(Gtk.Image(icon_name="list-add-symbolic"))
        self.add_app_row.connect("activated", lambda *_args: self.choose_app())
        self.apps_group.add(self.add_app_row)
        self._refresh_apps()
        return self.apps_group

    @staticmethod
    def _menu_name(name):
        return _("{app} (HelloShard)").format(app=name)

    def _refresh_apps(self):
        for row in self.app_rows:
            self.apps_group.remove(row)
        self.apps_group.remove(self.add_app_row)
        self.app_rows = [self._app_row(launcher) for launcher in apps.added()]
        for row in self.app_rows:
            self.apps_group.add(row)
        self.apps_group.add(self.add_app_row)

    def _app_row(self, launcher):
        info = apps.find_app(launcher.opens)
        row = Adw.ExpanderRow(
            title=GLib.markup_escape_text(launcher.name),
            subtitle=GLib.markup_escape_text(
                _("In your apps menu as “{name}”").format(name=self._menu_name(launcher.name))
                if info else _("No longer installed")))
        icon = info.get_icon() if info else None
        row.add_prefix(Gtk.Image(gicon=icon, pixel_size=32) if icon
                       else Gtk.Image(icon_name="application-x-executable", pixel_size=32))
        if info:
            start = Gtk.Button(icon_name="media-playback-start-symbolic",
                               valign=Gtk.Align.CENTER, css_classes=["flat"],
                               tooltip_text=_("Open Through HelloShard"))
            _name_control(start, _("Open {app} through HelloShard").format(app=launcher.name))
            start.connect("clicked", lambda *_args: self._open_added(launcher))
            row.add_suffix(start)
        chromium = Adw.SwitchRow(
            title=_("Use the Chromium proxy option"), active=launcher.chromium,
            subtitle=_("For apps built on Chromium or Electron, such as Discord or "
                       "VS Code, which ignore the usual proxy settings. Set for you "
                       "when you add an app."))
        chromium.connect("notify::active",
                         lambda switch, *_args: self._set_chromium(launcher, info, switch))
        row.add_row(chromium)
        remove = Adw.ActionRow(title=_("Remove from your apps menu"))
        button = Gtk.Button(label=_("Remove"), valign=Gtk.Align.CENTER,
                            css_classes=["destructive-action"])
        _name_control(button, _("Remove {app} from your apps menu").format(app=launcher.name))
        button.connect("clicked", lambda *_args: self._remove_app(launcher))
        remove.add_suffix(button)
        remove.set_activatable_widget(button)
        row.add_row(remove)
        return row

    def choose_app(self):
        """Pick an installed app to add."""
        taken = {launcher.opens for launcher in apps.added()}
        choices = sorted(
            (info for info in Gio.AppInfo.get_all()
             if isinstance(info, apps.desktop_app_info()) and info.should_show()
             and info.get_id() and not info.get_id().startswith(APP_ID)
             and info.get_id() not in taken),
            key=lambda info: info.get_display_name().casefold())
        search = Gtk.SearchEntry(placeholder_text=_("Search apps"), hexpand=True)
        _name_control(search, _("Search apps"))
        listbox = Gtk.ListBox(css_classes=["boxed-list"],
                              selection_mode=Gtk.SelectionMode.NONE, valign=Gtk.Align.START)
        for info in choices:
            row = Adw.ActionRow(title=GLib.markup_escape_text(info.get_display_name()),
                                activatable=True)
            icon = info.get_icon()
            row.add_prefix(Gtk.Image(gicon=icon, pixel_size=32) if icon
                           else Gtk.Image(icon_name="application-x-executable", pixel_size=32))
            row.app_info = info
            listbox.append(row)
        listbox.set_filter_func(
            lambda row: search.get_text().casefold()
            in row.app_info.get_display_name().casefold())
        search.connect("search-changed", lambda *_args: listbox.invalidate_filter())
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12,
                      margin_top=6, margin_bottom=18, margin_start=12, margin_end=12)
        box.append(search)
        box.append(listbox)
        view = Adw.ToolbarView(content=Gtk.ScrolledWindow(
            child=box, hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True))
        view.add_top_bar(Adw.HeaderBar())
        dialog = Adw.Dialog(title=_("Add App"), child=view, content_width=420,
                            content_height=560, focus_widget=search)

        def picked(_listbox, row):
            dialog.close()
            self.add_app(row.app_info)

        listbox.connect("row-activated", picked)
        dialog.present(self)
        return dialog

    def add_app(self, info):
        name = info.get_display_name()
        icon = info.get_icon()
        try:
            apps.write(info.get_id(), name, icon.to_string() if icon else None,
                       apps.is_chromium(info.get_string("Exec") or ""))
        except OSError as exc:
            self._toast(_("Could not change this: {error}").format(error=exc))
            return
        self._refresh_apps()
        self._toast(_("“{name}” is now in your apps menu").format(
            name=self._menu_name(name)))

    def _set_chromium(self, launcher, info, switch):
        icon = info.get_icon() if info else None
        try:
            apps.write(launcher.opens, launcher.name,
                       icon.to_string() if icon else None, switch.get_active())
            launcher.chromium = switch.get_active()
        except OSError as exc:
            self._toast(_("Could not change this: {error}").format(error=exc))

    def _remove_app(self, launcher):
        try:
            apps.remove(launcher)
        except OSError as exc:
            self._toast(_("Could not change this: {error}").format(error=exc))
            return
        self._refresh_apps()
        self._toast(_("Removed “{name}”").format(name=self._menu_name(launcher.name)))

    def _open_added(self, launcher):
        try:
            apps.desktop_app_info().new_from_filename(str(launcher.path)).launch([], None)
        except (GLib.Error, TypeError) as exc:
            self._toast(_("Could not change this: {error}").format(error=exc))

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
        self._log("WARNING", f"No login entry: {reason}", problems.LOGIN_ENTRY)
        self._toast(_("HelloShard is not allowed to start at login. You can allow "
                      "it in GNOME Settings, under Apps."), seconds=8)

    def _ask_for_login_entry(self):
        """Flatpak: the login entry also puts back settings after a crash, so
        ask for it the first time the proxy runs, not only for the switch."""
        if autostart.in_flatpak() and not self._login_entry_asked:
            self._login_entry_asked = True
            try:
                autostart.request_login_entry(
                    lambda reason: self._log("WARNING", f"No login entry: {reason}",
                                             problems.LOGIN_ENTRY))
            except OSError as exc:
                self._log("WARNING", f"No login entry: {exc}", problems.LOGIN_ENTRY)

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

    # ── Find What Works ──────────────────────────────────────────────────────
    @staticmethod
    def _problem(result):
        problem = result.problem
        if problem == finder.CUT_OFF:
            return _("Cut off after {size} KB").format(size=result.received // 1024)
        if problem == finder.TIMEOUT:
            return {"tcp": _("Timed out connecting"),
                    "tls": _("Timed out during TLS"),
                    "http": _("Timed out waiting for HTTP")}.get(result.stage, _("No answer"))
        if problem == finder.RESET:
            return {"tls": _("Connection closed during TLS"),
                    "http": _("Connection closed before an HTTP reply")}.get(
                        result.stage, _("Connection closed"))
        return {
            finder.DNS: _("Address not found"), finder.UNREACHABLE: _("Could not connect"),
            finder.INTERCEPTED: _("Certificate rejected"),
            finder.TLS: _("TLS failed"), finder.REFUSED: _("Connection refused"),
            finder.INVALID_HTTP: _("Invalid HTTP reply"),
        }.get(problem, _("Did not work"))

    @staticmethod
    def _http_advice(status):
        if status == 405:
            return _("The server does not allow this test request. Try opening the page in your browser.")
        if status == 429:
            return _("Too many requests. Wait before trying again.")
        if status in (401, 403):
            return _("The connection reached the site, but it denied this request. "
                     "Some sites refuse automated tests like this one. Try the page in your browser.")
        if status >= 500:
            return _("The server reported an error. Try again later.")
        return _("The server rejected this test request. A browser may get a different response.")

    def _test_outcome(self, kind, best, attempts):
        if kind == finder.HTTP:
            advice = self._http_advice(best.status)
            plain = {a.method: a.status for a in attempts if a.method < 0}
            outside, direct = plain.get(finder.ORDINARY), plain.get(finder.DIRECT)
            if outside and direct and outside != direct and best.method < 0:
                return (_("Without HelloShard: HTTP {outside} · With your DNS settings: HTTP {direct}").format(
                    outside=outside, direct=direct), advice)
            return _("Server replied with HTTP {status}").format(status=best.status), advice
        if kind == finder.CUT_OFF:
            return (_("The connection was cut off partway"),
                    _("The site answered, but its page stopped arriving after about {size} KB. "
                      "Some networks cut connections off like this, and no method here "
                      "got past it.").format(size=best.received // 1024))
        return {
            "direct": (_("The site’s home address replied without HelloShard"),
                       _("This checks the home address only. Other pages, sign-in and media can behave differently.")),
            "configured": (_("The site’s home address replied without splitting"),
                           _("The test with your DNS settings got a reply. The test without HelloShard failed. Open the page in your browser to check access.")),
            "ordinary-only": (_("The site’s home address replied only without HelloShard"),
                              _("Check your resolver settings and try again.")),
            "tls-timeout": (_("The secure handshake timed out"),
                            _("A connection opened, but TLS did not finish in time. Try another site to compare.")),
            "no-http": (_("TLS succeeded, but no valid HTTP reply arrived"),
                        _("The certificate passed verification. Try the page in your browser. It may handle the request differently.")),
            "unreachable": (_("Could not reach the tested address"),
                            _("Check your connection and try again later. The site may be offline.")),
            "intercepted": (_("Certificate rejected"),
                            _("Check the site name and your system clock. Keep certificate checks enabled.")),
            "no-luck": (_("No method worked"),
                        _("Check the results below. A failed connection alone cannot confirm blocking.")),
        }[kind]

    def find_what_works(self, name=""):
        """The test's window, with a site filled in if one is given."""
        if self.get_visible_dialog() is not None:
            return
        site = Adw.EntryRow(title=_("Blocked site, for example example.org"),
                            input_purpose=Gtk.InputPurpose.URL,
                            show_apply_button=False)
        test = Gtk.Button(label=_("Test"), valign=Gtk.Align.CENTER,
                          css_classes=["suggested-action"])
        site.add_suffix(test)
        site.set_text(name)
        ask = Adw.PreferencesGroup(
            description=_("Downloads the start of the site’s home page over HTTPS, without signing in. "
                          "The comparison also asks your system DNS for the site name."))
        ask.add(site)
        results = Adw.PreferencesGroup(title=_("Methods"), visible=False)
        progress = Gtk.Box(visible=False, focusable=True, halign=Gtk.Align.CENTER,
                           css_classes=["test-progress"],
                           accessible_role=Gtk.AccessibleRole.GROUP)
        progress.append(Gtk.Label(label=_("Testing…")))
        _name_control(progress, _("Testing…"))
        outcome_icon = Gtk.Image(pixel_size=32, valign=Gtk.Align.START)
        outcome_title = Gtk.Label(accessible_role=Gtk.AccessibleRole.STATUS,
                                  xalign=0, wrap=True, css_classes=["title-4"])
        outcome_text = Gtk.Label(xalign=0, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR)
        use = Gtk.Button(label=_("Use This Method"), halign=Gtk.Align.START,
                         visible=False, margin_top=6,
                         css_classes=["pill", "suggested-action"])
        # Long translations must fit the result card at large text sizes.
        use.get_child().set_wrap(True)
        use.get_child().set_justify(Gtk.Justification.CENTER)
        words = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, hexpand=True)
        for child in (outcome_title, outcome_text, use):
            words.append(child)
        outcome = Gtk.Box(spacing=14, visible=False, focusable=True,
                          accessible_role=Gtk.AccessibleRole.GROUP,
                          css_classes=["card", "test-result"])
        for side in ("top", "bottom", "start", "end"):
            getattr(outcome, f"set_margin_{side}")(0)
        inner = Gtk.Box(spacing=14, margin_top=14, margin_bottom=14,
                        margin_start=14, margin_end=14, hexpand=True)
        inner.append(outcome_icon)
        inner.append(words)
        outcome.append(inner)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18,
                      margin_top=12, margin_bottom=24, margin_start=18, margin_end=18)
        for child in (ask, progress, outcome, results):
            box.append(child)
        if apps.available():
            box.append(Gtk.Label(
                label=_("Works in your browser but not in another app? Some apps "
                        "ignore GNOME’s proxy setting. Add them in Settings, under "
                        "Apps That Ignore the Proxy."),
                xalign=0, wrap=True, css_classes=["dim-label", "caption"]))
        view = Adw.ToolbarView(content=Gtk.ScrolledWindow(
            child=box, hscrollbar_policy=Gtk.PolicyType.NEVER, propagate_natural_height=True))
        view.add_top_bar(Adw.HeaderBar())
        dialog = Adw.Dialog(title=_("Find What Works"), child=view, content_width=480,
                            content_height=640, focus_widget=test if name else site)
        state = {"open": True, "rows": {}, "search": 0}
        dialog.connect("closed", lambda *_args: state.update(open=False))

        def show_attempt(search, result):
            if not state["open"] or search != state["search"]:
                return
            row, icon = state["rows"][(result.method, result.frag)]
            icon.set_visible(False)
            mark = Gtk.Image(icon_name="object-select-symbolic" if result.ok
                             else "window-close-symbolic",
                             css_classes=["success" if result.ok else "dim-label"])
            row.add_suffix(mark)
            if result.status and result.problem != finder.CUT_OFF:
                detail = _("HTTP {status} in {seconds} s").format(
                    status=result.status, seconds=locale.format_string("%.1f", result.seconds))
            elif result.ok:
                detail = _("Worked in {seconds} s").format(seconds=locale.format_string("%.1f", result.seconds))
            else:
                detail = self._problem(result)
            row.set_subtitle(detail)

        def interrupted():
            use.set_visible(False)
            results.set_visible(False)
            present_result(_("Connection changed"),
                           _("Run the test again on your current network."), False)

        def finished(search, name, session, attempts, error):
            if not state["open"] or search != state["search"]:
                return
            test.set_sensitive(True)
            site.set_sensitive(True)
            use.set_visible(False)
            snapshot = state["snapshot"]
            if isinstance(error, finder.NetworkChanged) or not learned.shared().current(snapshot):
                interrupted()
                return
            if error is not None:
                results.set_visible(False)
                title = _("Could not look up {site}").format(site=name)
                reason = problems.of(error)
                if reason == problems.SITE_MISSING:
                    text = _("DNS reported that this name does not exist. Check the spelling.")
                elif reason == problems.NO_ADDRESS:
                    text = _("DNS returned no IPv4 or IPv6 address for this name.")
                elif reason == problems.SECURE_DNS:
                    title = _("Secure DNS lookup failed")
                    text = _("Check your connection and resolver settings. No connection methods were tested.")
                elif reason == problems.NO_ROUTE:
                    title = _("No route to the address")
                    text = _("DNS found an address, but your network has no route to it.")
                elif reason == problems.PRIVATE:
                    title = _("Not opened for your safety")
                    text = _("This name points to your computer or a device on your network. "
                             "If you expect that, let the site skip HelloShard.")
                else:
                    text = _("Check your connection and DNS settings, then try again.")
            else:
                kind, best = finder.verdict(attempts)
                if kind == "found":
                    current = shaping.key(session.method, session.fragment)
                    # The current method may have replied even if another ranked first.
                    matched = next((a for a in attempts if a.ok and
                                    shaping.key(a.method, a.frag) == current), None)
                    title = _("The site’s home address replied with “{method}”").format(
                        method=(matched or best).label)
                    text = _("Open the page in your browser to check access.")
                    if session.method == shaping.AUTO:
                        if learned.shared().worked(name, best.method, best.frag, snapshot) is None:
                            interrupted()
                            return
                        text = _("Automatic now uses this method for {site}.").format(site=name) + " " + text
                    elif matched:
                        text = _("This is your current method.") + " " + text
                    else:
                        use.set_visible(True)
                        state["best"] = best
                else:
                    title, text = self._test_outcome(kind, best, attempts)
            good = error is None and kind in ("found", "direct", "configured")
            if good:
                shown = matched if kind == "found" and matched else best
                if 0 < shown.received < finder.ENOUGH:
                    text += " " + _("The page was small, so this could not show whether "
                                    "longer downloads are cut off.")
            present_result(title, text, good)

        def present_result(title, text, good):
            outcome_title.set_label(title)
            outcome_text.set_label(text)
            outcome_text.set_visible(bool(text))
            outcome_icon.set_from_icon_name("object-select-symbolic" if good
                                            else "dialog-warning-symbolic")
            for css in ("success", "warning"):
                outcome_icon.remove_css_class(css)
            outcome_icon.add_css_class("success" if good else "warning")
            _name_control(outcome, f"{title}. {text}" if text else title)
            outcome.set_visible(True)
            # Keep the user's place if they navigated away while testing.
            if self.get_focus() is progress:
                outcome.grab_focus()
            progress.set_visible(False)

        def run_test(*_args):
            name = finder.clean_site(site.get_text())
            if name is None:
                site.add_css_class("error")
                self._toast(_("Enter a site name, such as example.org"))
                return
            site.remove_css_class("error")
            site.set_text(name)
            state["search"] += 1
            search = state["search"]
            snapshot = state["snapshot"] = learned.shared().snapshot()
            use.set_visible(False)
            progress.set_visible(True)
            progress.grab_focus()
            test.set_sensitive(False)
            site.set_sensitive(False)
            outcome.set_visible(False)
            for row, _icon in state["rows"].values():
                results.remove(row)
            state["rows"].clear()
            # Keep DNS, method comparison and learning on the same snapshot.
            # Edits awaiting a restart do not describe the running proxy.
            session = self.running_with or self._session_settings()
            for method, frag in finder.candidates(session.secure):
                row = Adw.ActionRow(title=finder.label(method, frag, session.secure),
                                    subtitle=_("Testing…"))
                spinner = Gtk.Spinner(spinning=True)
                row.add_suffix(spinner)
                results.add(row)
                state["rows"][(method, frag)] = (row, spinner)
            results.set_visible(True)

            def work():
                try:
                    attempts = finder.find(
                        name, session.secure, session.url, session.fallback,
                        report=lambda a: GLib.idle_add(show_attempt, search, a),
                        current=lambda: learned.shared().current(snapshot))
                except (OSError, ValueError, finder.NetworkChanged) as exc:
                    return None, exc
                return attempts, None

            def body():
                attempts, error = work()
                GLib.idle_add(finished, search, name, session, attempts, error)

            threading.Thread(target=body, daemon=True).start()

        def apply(*_args):
            if not learned.shared().current(state["snapshot"]):
                interrupted()
                outcome.grab_focus()
                return
            best = state["best"]
            self.settings = {**self.settings, "method": best.method}
            if best.method in shaping.USES_PIECE_SIZE:
                self.settings["fragment"] = best.frag
            self._load_settings_into_rows()
            self._settings_edited()
            dialog.close()
            if self.state == ON:
                self._restart()
                self._toast(_("Now using “{method}”").format(method=best.label))
            else:
                self._toast(_("“{method}” is used when you turn the proxy on").format(
                    method=best.label))

        test.connect("clicked", run_test)
        site.connect("entry-activated", run_test)
        use.connect("clicked", apply)
        dialog.present(self)

    # ── Settings ─────────────────────────────────────────────────────────────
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
        for widget in (self.set_url, self.url_note):
            (widget.add_css_class if error else widget.remove_css_class)("error")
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

    # ── Session state ────────────────────────────────────────────────────────
    def _set_state(self, state):
        self.state = state
        # Quick Settings can stop the proxy while the close prompt is open.
        if state != ON and self._close_prompt is not None:
            self._close_prompt.force_close()
            self._close_prompt = None
        busy = state in (STARTING, STOPPING)
        self.lookup_action("toggle").set_enabled(not busy)
        self.lookup_action("hide").set_enabled(state == ON)
        self.power_stack.set_visible_child_name("busy" if busy else "icon")
        self.power_spinner.set_spinning(busy)
        (self.power.add_css_class if state == ON
         else self.power.remove_css_class)("on")
        label = _("Stop Proxy") if state == ON else _("Start Proxy")
        title, text = {
            OFF: (_("Proxy is off"), _("Apps connect directly. Press the button to start.")),
            STARTING: (_("Starting…"), _("Pointing GNOME at HelloShard")),
            ON: (_("Proxy is on"), _("Apps that use the system proxy go through HelloShard")),
            STOPPING: (_("Stopping…"), _("Restoring your proxy settings")),
        }[state]
        _name_control(self.power, title if busy else label)
        self.power.set_tooltip_text(title if busy else label)
        self.power.update_state([Gtk.AccessibleState.BUSY], [busy])
        self.status_title.set_label(title)
        self.status_text.set_label(text)
        show = getattr(self.get_application(), "show_proxy_state", None)
        if show is not None:
            show(state in (ON, STARTING), busy, self.proxy.port if state == ON else 0)
        self.stats.set_reveal_child(state == ON)
        self._update_stats()
        self._refresh_settings_ui()

    def _on_toggle(self):
        if self.state == OFF:
            self.start()
        elif self.state == ON:
            self.stop()

    def start(self):
        # Commit a number still being typed into a spin row.
        self.set_port.update()
        self.set_frag.update()
        port, frag, method, secure, url, fallback = wanted = self._session_settings()
        if url and self._url_error():
            self.stack.set_visible_child_name("settings")
            self.set_url.grab_focus()
            self._toast(_("Fix the custom resolver URL first"))
            return
        self._save_settings()
        self._set_state(STARTING)

        def work():
            try:
                self.proxy.start(port, frag, secure, doh_url=url,
                                 fallback=fallback, method=method)
            except Exception as exc:
                return exc
            return None

        self._run(work, lambda error: self._started(error, wanted))

    def _started(self, error, wanted):
        if error is not None:
            message = describe_start_error(error, wanted[0])
            self._log("ERROR", f"Could not start: {message}", problems.START)
            self._set_state(OFF)
            self.present()        # it may have been starting in the background
            self._toast(message, seconds=8)
            return
        self.running_with = wanted
        self.restore_failed = False
        self._set_state(ON)
        self._ask_for_login_entry()
        if self._update_check_failed:
            self._check_updates()       # GitHub may be reachable through the proxy

    def stop(self, then=None):
        """End the session, then call `then(ok)`."""
        self._after_stop = then
        self._set_state(STOPPING)

        def work():
            try:
                self.proxy.stop()
            except Exception as exc:
                return exc
            return None

        self._run(work, self._stopped)

    def _stopped(self, error=None):
        self.running_with = None
        self.restore_failed = error is not None
        if error is not None:
            self._log("ERROR", f"Could not restore proxy settings: {error}", problems.RESTORE)
        self._set_state(OFF)
        then, self._after_stop = self._after_stop, None
        if then is not None:
            then(error is None)

    def _restart(self):
        self.stop(then=lambda ok: self.start() if ok else None)

    def _run(self, work, done):
        """Run blocking work off the UI thread, then done(result) on it."""
        def body():
            result = work()
            GLib.idle_add(lambda: (done(result), GLib.SOURCE_REMOVE)[1])
        self._busy_thread = threading.Thread(target=body, daemon=True)
        self._busy_thread.start()

    # ── Banner ───────────────────────────────────────────────────────────────
    def _refresh_banner(self):
        banner = None
        if self.state == OFF and self.restore_failed:
            banner = (_("Your proxy settings could not be restored, so apps may be "
                        "offline"), _("Try Again"), self.stop)
        elif self.state == ON and self._proxy_taken_over():
            banner = (_("GNOME proxy settings changed"), _("Use HelloShard"), self._restart)
        elif self.state == ON and self._signing_in:
            banner = (_("Secure DNS is off while you sign in to this network"),
                      _("Turn On Now"), self.proxy.end_sign_in)
        elif self._sign_in_blocked():
            banner = (_("This network wants you to sign in"), _("Sign In…"),
                      self.sign_in)
        elif (self.state == ON and self.running_with != self._session_settings()
              and not (self.doh_url and not self.settings["no_doh"]
                       and self._url_error())):
            banner = (_("Restart the proxy to use your new settings"), _("Restart"),
                      self._restart)
        elif (self.state == ON and self._dns_blocked
              and not self.running_with.fallback):
            banner = (_("Secure DNS cannot be reached, so sites may not load"),
                      _("DNS Settings"),
                      lambda: self.stack.set_visible_child_name("settings"))
        elif self.new_version and updates.comes_with_system_updates():
            banner = (_("HelloShard {version} arrives with your next software "
                        "updates").format(version=self.new_version), _("What’s New"),
                      self._open_releases)
        elif self.new_version:
            banner = (_("HelloShard {version} is available").format(
                version=self.new_version), _("Download"), self._open_releases)
        if banner is None:
            self.banner.set_revealed(False)
            return
        title, button, self._banner_action = banner
        self.banner.set_tooltip_text(title)
        self.banner.set_title(title)
        self.banner.set_button_label(button)
        self.banner.set_revealed(True)

    def _check_updates(self):
        if updates.from_flathub() or not (self.settings["check_updates"]
                                          and self.settings["welcomed"]):
            return

        proxy = self.proxy.addr if self.state == ON else None

        def work():
            try:
                return updates.newer_version(proxy), False
            except updates.CheckFailed:
                return None, True

        def found(result):
            version, self._update_check_failed = result
            if self._update_check_failed and proxy is None and self.state == ON:
                self._check_updates()       # the proxy was turned on meanwhile
                return
            self.set_updates.set_subtitle(
                _("Could not check. HelloShard tries again when you turn the proxy on")
                if self._update_check_failed else self._updates_text())
            if not self._update_check_failed:
                self.new_version = version
                self._refresh_banner()

        self._run(work, found)

    def _open_releases(self):
        Gtk.UriLauncher.new(updates.RELEASES_URL).launch(self, None, None)

    def _watch_dns(self):
        blocked = secure_dns_failures() >= DNS_FAILURES_TO_WARN
        if blocked != self._dns_blocked:
            self._dns_blocked = blocked
            self._refresh_banner()

    # ── Signing in to a network ──────────────────────────────────────────────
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

    # ── Periodic update ──────────────────────────────────────────────────────
    def _network_changed(self, *_args, resumed=False):
        clear_caches(resume_only=resumed)
        self.proxy.network_changed(resumed)
        self._watch_dns()
        self._watch_sign_in()

    def _tick(self):
        try:
            offset = networks.suspended_seconds()
            if offset - self._sleep_offset > 1:
                self._network_changed(resumed=True)
            self._sleep_offset = offset
            # The accept loop can fail and end the session on its own thread;
            # this is where the window learns of it.
            if self.state == ON and self.proxy.take_unexpected_stop():
                self._stopped()
                note = Gio.Notification.new(_("HelloShard stopped unexpectedly"))
                note.set_body(_("Your previous proxy settings were restored."))
                self.get_application().send_notification("stopped", note)
            self._drain_log()
            self._update_stats()
            self._watch_dns()
            self._watch_sign_in()
        except Exception as exc:
            print(f"helloshard: {exc!r}")
        return GLib.SOURCE_CONTINUE

    def _update_stats(self):
        if self.state != ON:
            return
        active, total = self.proxy.connections
        self.stat_uptime.set_label(
            format_uptime(time.monotonic() - (self.proxy.started_at or time.monotonic())))
        self.stat_active.set_label(str(active))
        self.stat_total.set_label(f"{total:,}")

    # ── Activity log ─────────────────────────────────────────────────────────
    def _drain_log(self):
        fresh = []
        omitted, runs = self.proxy.log_q.drain(LOG_DRAIN_PER_TICK)
        for event, count in runs:
            level, msg = event
            if level in ("WARNING", "ERROR"):
                self.problems_seen[getattr(event, "problem", problems.OTHER)] += count
            entry = ((level, msg) if self.settings["verbose"]
                     else friendly_format(level, msg))
            if entry is not None:
                fresh.append((*entry, count))
        if omitted:
            # Put the notice after this batch so a full buffer cannot
            # immediately push it out of the visible history.
            self.problems_seen[problems.OMITTED] += omitted
            fresh.append(("INFO", f"Activity backlog full. Omitted {omitted:,} older events.", 1))
        if fresh:
            self._add_entries(fresh)

    def _log(self, level, text, problem=problems.OTHER):
        self._drain_log()          # keep events in the order they happened
        if level in ("WARNING", "ERROR"):
            self.problems_seen[problem] += 1
        self._add_entries([(level, text, 1)])

    def _add_entries(self, entries):
        """Add (level, text, count) runs, oldest first. Repeats become one counted
        entry, since browsers open many connections to the same site."""
        newest = self.log.get_item(0)
        replace = 0
        added = []
        for level, text, count in entries:
            last = added[-1] if added else newest
            if last is not None and (last.level, last.text) == (level, text):
                merged = LogEntry(level, text, last.count + count)
                if added:
                    added[-1] = merged
                else:
                    added.append(merged)
                    replace = 1
            else:
                added.append(LogEntry(level, text, count))
        self.log.splice(0, replace, added[::-1])
        excess = self.log.get_n_items() - LOG_MAX_ENTRIES
        if excess > 0:
            self.log.splice(LOG_MAX_ENTRIES, excess, [])

    def _log_matches(self, entry):
        if self.problems.get_active() and entry.level not in ("WARNING", "ERROR"):
            return False
        return self.search.get_text().strip().lower() in entry.text.lower()

    def _refilter(self):
        self.log_filter.changed(Gtk.FilterChange.DIFFERENT)
        self._update_log_page()

    def _update_log_page(self):
        if not hasattr(self, "log_pages"):
            return
        if self.log_view.get_n_items():
            self.log_pages.set_visible_child_name("list")
            return
        filtered = self.log.get_n_items() > 0
        self.log_empty.set_title(_("No Matches") if filtered else _("No Activity Yet"))
        self.log_empty.set_description(
            _("Try a different search or filter") if filtered
            else _("Connections appear here while the proxy is on"))
        self.log_pages.set_visible_child_name("empty")

    @staticmethod
    def _setup_log_row(_factory, item):
        row = Gtk.Box(spacing=12, css_classes=["log-row"])
        # Everything but the menu button lines up with the first line of text.
        line = Gtk.Align.BASELINE_CENTER
        row.icon = Gtk.Image(valign=line)
        row.text = Gtk.Label(xalign=0, hexpand=True, valign=line, wrap=True, selectable=True,
                             wrap_mode=Pango.WrapMode.WORD_CHAR)
        row.count = Gtk.Label(valign=line, css_classes=["caption", "dim-label", "numeric"])
        row.time = Gtk.Label(valign=line, css_classes=["caption", "dim-label", "numeric"])
        row.more = Gtk.MenuButton(icon_name="view-more-symbolic", valign=Gtk.Align.START,
                                  css_classes=["flat", "circular"],
                                  tooltip_text=_("More Options"))
        for widget in (row.icon, row.text, row.count, row.time, row.more):
            row.append(widget)
        item.set_child(row)
        item.set_activatable(False)
        item.set_focusable(True)

    @staticmethod
    def _bind_log_row(_factory, item):
        row, entry = item.get_child(), item.get_item()
        icon, style = _LEVEL_ICONS.get(entry.level, _DEFAULT_ICON)
        severity = {"WARNING": _("Warning"), "ERROR": _("Error")}.get(entry.level)
        item.set_accessible_label(", ".join(part for part in (
            severity, entry.text, f"×{entry.count}" if entry.count > 1 else "", entry.time) if part))
        row.icon.set_from_icon_name(icon)
        row.icon.set_css_classes([style])
        row.text.set_label(entry.text.removeprefix("→").strip())
        row.count.set_label(f"×{entry.count}" if entry.count > 1 else "")
        row.time.set_label(entry.time)
        site = Window._site_in(entry)
        row.more.set_visible(site is not None)
        if site is not None:
            _name_control(row.more, _("More options for {site}").format(site=site))
            menu = Gio.Menu()
            if finder.clean_site(site) is not None:
                item = Gio.MenuItem.new(_("Test {site}").format(site=site), None)
                item.set_action_and_target_value("win.test-site", GLib.Variant("s", site))
                menu.append_item(item)
            item = Gio.MenuItem.new(_("Skip HelloShard for {site}").format(site=site), None)
            item.set_action_and_target_value("win.skip-site", GLib.Variant("s", site))
            menu.append_item(item)
            row.more.set_menu_model(menu)

    # ── Small actions ────────────────────────────────────────────────────────
    def _toast(self, text, seconds=4):
        self.toasts.add_toast(Adw.Toast(title=GLib.markup_escape_text(text),
                                        timeout=seconds))

    def _copy_address(self, *_args):
        self.get_clipboard().set(self.row_address.get_subtitle())
        self._toast(_("Address copied"))

    def _copy_log(self, *_args):
        entries = [self.log_view.get_item(i)
                   for i in range(self.log_view.get_n_items() - 1, -1, -1)]
        self.get_clipboard().set("\n".join(
            f"{e.time}  {e.level:<7}  {e.text}"
            + (f"  (×{e.count})" if e.count > 1 else "") for e in entries))
        self._toast(_("Log copied"))

    def _diagnostic_report(self):
        current = self._session_settings()
        session = self.running_with or current
        matches = None
        if self.state == ON and self._system_proxy:
            matches = not self._proxy_taken_over()
        settings = dict(port=session.port, fragment=session.fragment, method=session.method,
                        no_doh=not session.secure, dns_fallback=session.fallback)
        toolkit = (f"GTK {Gtk.get_major_version()}.{Gtk.get_minor_version()}, "
                   f"libadwaita {Adw.VERSION_S}")
        active, total = self.proxy.connections
        return diagnostics.report(
            settings, bool(session.url), self.state == ON,
            total, self.problems_seen, toolkit,
            len(learned.shared()), matches=matches, pending=session != current,
            active=active, signing_in=self._signing_in, health=self.proxy.health())

    def _copy_diagnostics(self, *_args):
        self._drain_log()
        self.get_clipboard().set(self._diagnostic_report())
        self._toast(_("Diagnostics copied"))

    def _on_find(self):
        self.stack.set_visible_child_name("activity")
        self.search.grab_focus()

    # ── Closing ──────────────────────────────────────────────────────────────
    def _on_close_request(self, *_args):
        if self.state == OFF:
            self.get_application().finish()
        elif self.state == ON and self._close_prompt is None:
            dialog = Adw.AlertDialog(
                heading=_("Stop the proxy and quit?"),
                body=_("HelloShard can also keep running without a window. "
                       "Open it again to get back here."))
            dialog.add_response("cancel", _("_Cancel"))
            dialog.add_response("hide", _("_Keep Running"))
            dialog.add_response("stop", _("_Stop and Quit"))
            dialog.set_response_appearance("stop", Adw.ResponseAppearance.DESTRUCTIVE)
            dialog.set_default_response("hide")
            dialog.set_close_response("cancel")
            self._close_prompt = dialog
            dialog.connect("response", self._on_close_response)
            dialog.present(self)
        return True

    def _on_close_response(self, dialog, response):
        if dialog is not self._close_prompt:
            return
        self._close_prompt = None
        if response == "hide" and self.state == ON:
            self.set_visible(False)
        elif response == "stop":
            self.quit_cleanly()

    def quit_cleanly(self):
        if self.state in (STARTING, STOPPING):
            return                # finishing that first; ask again in a moment
        if self.state == ON:
            # If the settings could not be restored, stay open and say so.
            self.stop(then=lambda ok: self.get_application().finish() if ok
                      else self.present())
        else:
            self.get_application().finish()


class HelloShardApp(Adw.Application):
    def __init__(self, background=False, turn_on=False):
        super().__init__(application_id=APP_ID)
        self._background = background      # first activation only
        self._turn_on = turn_on            # after a restart for a new language
        i18n.apply_to_toolkit()
        GLib.set_application_name("HelloShard")
        self.window = None
        self.proxy = None
        self.connect("startup", self._on_startup)
        self.connect("activate", self._on_activate)

    def _on_startup(self, _app):
        Gtk.Window.set_default_icon_name("helloshard")
        display = Gdk.Display.get_default()
        Gtk.IconTheme.get_for_display(display).add_search_path(str(ICON_DIR))
        provider = Gtk.CssProvider()
        provider.load_from_path(str(STYLE_PATH))
        Gtk.StyleContext.add_provider_for_display(
            display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

        for name, handler, keys in (("quit", self._on_quit, ["<Control>q"]),
                                    ("about", self._on_about, []),
                                    ("start-proxy", self._on_start_proxy, []),
                                    ("sign-in", self._on_sign_in, [])):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", handler)
            self.add_action(action)
            self.set_accels_for_action(f"app.{name}", keys)
        # For GNOME's quick settings toggle (packaging/shell-extension), over
        # D-Bus: its state says whether the proxy is on, and setting it turns
        # the proxy on or off.
        proxy = Gio.SimpleAction.new_stateful("proxy", None, GLib.Variant("b", False))
        proxy.connect("change-state", self._on_proxy_change)
        self.add_action(proxy)
        # For the launchers of added apps (apps.py), which must not trust
        # whatever else may be listening on the port. 0 while the proxy is off.
        port = Gio.SimpleAction.new_stateful("port", None, GLib.Variant("i", 0))
        port.connect("change-state", lambda *_args: None)       # not to be set by others
        self.add_action(port)
        self.set_accels_for_action("win.shortcuts", ["<Control>question", "<Control>slash"])
        self.set_accels_for_action("win.hide", ["<Control>h"])
        self.set_accels_for_action("win.toggle", ["<Control>p"])
        self.set_accels_for_action("win.find", ["<Control>f"])
        self.set_accels_for_action("win.find-what-works", ["<Control>t"])
        self.set_accels_for_action("window.close", ["<Control>w"])
        for index, page in enumerate(("home", "activity", "settings"), start=1):
            self.set_accels_for_action(f"win.page::{page}", [f"<Alt>{index}"])

    def _on_activate(self, _app):
        if self.window is None:
            # GTK already keeps this app single. The lock also covers an older
            # HelloShard still running during an upgrade.
            try:
                locked = self._wait_for_lock()
                problem = _("An older HelloShard is still running. Close it, then "
                            "open this one again.")
            except OSError as exc:
                locked, problem = False, _("HelloShard cannot use its data folder: "
                                           "{error}").format(error=exc)
            if not locked:
                if self._background:
                    # Started at login while another copy, such as the deb
                    # beside the Flatpak, already runs: nothing to show.
                    print(f"helloshard: {problem}", file=sys.stderr)
                    return
                self._show_blocked(problem)
                return
            self.proxy = ProxyServer()
            self.proxy.recover()
            atexit.register(self._stop_now)
            # Logging out or shutting down ends the app with one of these.
            # Without cleanup GNOME would keep pointing at a dead proxy and
            # leave the user offline at the next login.
            for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                GLib.unix_signal_add(GLib.PRIORITY_HIGH, sig, self._on_signal)
            self.window = Window(self)
            if self._background:
                self.window.start()
                return
            if self._turn_on:
                self.window.start()
        self.window.present()
        if not self.window.settings["welcomed"]:
            self.window.settings["welcomed"] = True      # show it only once
            self.window.show_welcome()

    def show_proxy_state(self, on, busy, port=0):
        action = self.lookup_action("port")
        if action is not None:
            action.set_state(GLib.Variant("i", port))
        # Keep the boolean target for older extensions. While the action
        # is disabled, Quick Settings can show the transition in progress.
        action = self.lookup_action("proxy")
        if action is not None:
            action.set_enabled(not busy)
            if action.get_state().get_boolean() != on:
                action.set_state(GLib.Variant("b", on))

    def _on_proxy_change(self, _action, value):
        """The quick settings toggle was switched. The action's state follows
        the proxy, not the request, so a refused or failed change shows."""
        window = self.window
        if window is None:
            return
        if value.get_boolean():
            if window.state == OFF:
                window.start()
        elif window.state == ON:
            window.stop(then=self._stopped_from_outside)

    def _stopped_from_outside(self, ok):
        # Turned off while running without a window: nothing is left to show.
        if not ok:
            self.window.present()
        elif not self.window.get_visible():
            self.finish()

    def _on_start_proxy(self, *_args):
        """An app's HelloShard launcher needs the proxy (see apps.py)."""
        if self.window is not None and self.window.state == OFF:
            self.window.start()

    def _on_sign_in(self, *_args):
        """The notification about a network's sign-in page was clicked."""
        if self.window is not None:
            self.window.present()
            self.window.sign_in()

    @staticmethod
    def _wait_for_lock(seconds=3):
        # The login recovery task may hold the lock for a moment.
        deadline = time.monotonic() + seconds
        while not acquire_app_lock():
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)
        return True

    def _show_blocked(self, problem):
        window = Adw.ApplicationWindow(application=self, title="HelloShard",
                                       default_width=420, default_height=340)
        button = Gtk.Button(label=_("Close"), halign=Gtk.Align.CENTER,
                            css_classes=["pill", "suggested-action"])
        button.connect("clicked", lambda *_args: window.close())
        view = Adw.ToolbarView(content=Adw.StatusPage(
            icon_name="helloshard", title=_("HelloShard Can’t Open"),
            description=GLib.markup_escape_text(problem), child=button))
        view.add_top_bar(Adw.HeaderBar())
        window.set_content(view)
        window.present()

    def _on_quit(self, *_args):
        if self.window is not None:
            self.window.quit_cleanly()
        else:
            self.quit()

    def _on_signal(self):
        self._stop_now()
        self.finish()
        return GLib.SOURCE_REMOVE

    def _stop_now(self):
        """Last chance to restore the proxy. Does nothing once restored."""
        try:
            if self.proxy is not None:
                self.proxy.stop()
        except Exception:
            pass

    def finish(self):
        if self.window is not None:
            self.window._save_settings(quiet=True)
        self._stop_now()
        self.withdraw_notification("sign-in")
        self.quit()

    def _on_about(self, *_args):
        about = Adw.AboutDialog(
            application_name="HelloShard", application_icon="helloshard",
            developer_name="SpiderX09", version=__version__,
            website=REPOSITORY,
            issue_url=f"{REPOSITORY}/issues/new/choose",
            license_type=Gtk.License.MIT_X11,
            developers=["SpiderX09"],
            comments=_("Splits the start of each secure connection so it gets past "
                       "filters that read website names. Not a VPN: it does not "
                       "hide your IP address.\n\nBuilt on Reuzola’s SNIper."),
        )
        # Translators: your names, one per line. Leave empty if unsure.
        credits = _("translator-credits")
        if credits != "translator-credits":
            about.set_translator_credits(credits)
        about.present(self.window)

"""GTK 4 / libadwaita interface for the HelloShard GNOME proxy."""
from __future__ import annotations

import atexit
import errno
import locale
import signal
import sys
import threading
import time
from collections import Counter, defaultdict

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from helloshard import (  # noqa: E402
    __version__, APP_ID, diagnostics, i18n, memory, networks, REPOSITORY, skiplist,
    updates)
from helloshard.i18n import _, local, N_, Text  # noqa: E402
from helloshard.linuxprefs import load_custom_doh_url  # noqa: E402
from helloshard.linuxproxy import acquire_app_lock  # noqa: E402
from helloshard.linuxsettings import load_linux_settings  # noqa: E402
from helloshard.resources import ICON_DIR, STYLE_PATH  # noqa: E402
from helloshard.server import ProxyServer  # noqa: E402
from helloshard.settings import default_settings  # noqa: E402
from helloshard.ui_activity import ActivityPage  # noqa: E402
from helloshard.ui_apps import AppsGroup  # noqa: E402
from helloshard.ui_finder import FindWhatWorks  # noqa: E402
from helloshard.ui_network import NetworkWatch  # noqa: E402
from helloshard.ui_settings import SettingsPage  # noqa: E402
from helloshard.ui_skiplist import SkipListGroup  # noqa: E402
from helloshard.widgets import name_control, OFF, ON, pill, STARTING, STOPPING  # noqa: E402


TICK_MS = 200
UPDATE_CHECK_SECONDS = 24 * 60 * 60

DEFAULT_WIDTH = 560
NARROW_BELOW = 520        # pixels; more where page names are longer
HEADER_EXTRAS = 160       # the menu and window buttons beside the page names


def format_uptime(seconds):
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}:{minutes:02}:{secs:02}" if hours else f"{minutes}:{secs:02}"


def describe_start_error(exc, port):
    """A start failure in words that say what to do about it."""
    code = getattr(exc, "errno", None)
    if code == errno.EADDRINUSE:
        return Text(N_("Port {port} is already in use. Choose another in Settings."),
                    port=port)
    if code == errno.EACCES:
        return Text(N_("Port {port} is not allowed. Choose one above 1024 in Settings."),
                    port=port)
    return str(exc)


class Window(ActivityPage, SettingsPage, SkipListGroup, AppsGroup, FindWhatWorks, NetworkWatch,
             Adw.ApplicationWindow):
    """The one window. Its larger parts are the classes in the ui_*.py files."""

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
        self.problems_at = {}       # when each kind was last seen, by BOOTTIME
        self.problem_sites = defaultdict(diagnostics.Sites)
        self.usage = diagnostics.Usage()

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
        GLib.timeout_add_seconds(memory.GIVE_BACK_SECONDS,
                                 lambda: (memory.give_back(), GLib.SOURCE_CONTINUE)[1])
        self.connect("close-request", self._on_close_request)
        # Refresh before the first frame, including after a background start.
        self.connect("map", lambda *_args: self._update_stats())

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
        header.pack_end(name_control(menu_button))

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
                    keys = Gtk.accelerator_get_label(key, mods)
                    row.add_suffix(Gtk.Label(label=keys, css_classes=["numeric"]))
                    # The row is named by its title alone, which leaves out the keys.
                    row.reset_relation(Gtk.AccessibleRelation.LABELLED_BY)
                    name_control(row, f"{title}, {keys}")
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
        self.row_address.add_suffix(name_control(copy))
        self.row_dns = self._link_row(_("DNS"))
        self.row_frag = self._link_row(_("Method"))
        for row in (self.row_address, self.row_dns, self.row_frag):
            details.add(row)

        find = pill(_("Site Still Blocked?"), action_name="win.find-what-works")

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
        name_control(self.power, title if busy else label)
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
            self._log("start_failed", error=message)
            self._set_state(OFF)
            self.present()        # it may have been starting in the background
            self._toast(local(message), seconds=8)
            return
        self.running_with = wanted
        self.restore_failed = False
        self._set_state(ON)
        if self.proxy.replaced_proxy:
            self._toast(_("Your own proxy is paused"), seconds=8)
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
            self._log("restore_failed", error=error)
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
            self.usage.sample(self.proxy.connections[0])
            self._watch_dns()
            self._watch_sign_in()
        except Exception as exc:
            print(f"helloshard: {exc!r}")
        return GLib.SOURCE_CONTINUE

    def _update_stats(self):
        if self.state != ON or not self.get_mapped():
            return
        active, total = self.proxy.connections
        self.stat_uptime.set_label(
            format_uptime(time.monotonic() - (self.proxy.started_at or time.monotonic())))
        self.stat_active.set_label(str(active))
        self.stat_total.set_label(locale.format_string("%d", total, grouping=True))

    # ── Small actions ────────────────────────────────────────────────────────
    def _toast(self, text, seconds=4):
        self.toasts.add_toast(Adw.Toast(title=GLib.markup_escape_text(text),
                                        timeout=seconds))

    def _copy_address(self, *_args):
        self.get_clipboard().set(self.row_address.get_subtitle())
        self._toast(_("Address copied"))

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

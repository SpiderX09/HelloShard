"""Drive the real window through a session. Needs a display and a D-Bus session:

    dbus-run-session -- xvfb-run -a python3 tests/ui_smoke.py

It uses a temporary home and settings store, so it never touches the proxy
settings of the desktop it runs on.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import threading
import traceback

_HOME = tempfile.mkdtemp(prefix="helloshard-smoke-")
for _name in ("CONFIG", "STATE", "DATA", "CACHE"):
    os.environ[f"XDG_{_name}_HOME"] = os.path.join(_HOME, _name.lower())
os.environ.update(GSETTINGS_BACKEND="keyfile", XDG_CURRENT_DESKTOP="GNOME",
                  LANGUAGE=os.environ.get("HELLOSHARD_TEST_LANGUAGE", "en"))
# HELLOSHARD_TEST_SRC tests an installed copy, such as the one in the Flatpak.
sys.path.insert(0, os.environ.get("HELLOSHARD_TEST_SRC")
                or os.path.join(os.path.dirname(__file__), "..", "src"))

# A stand-in app for "Apps That Ignore the Proxy". It records the proxy it
# was given. Written before GLib starts, so its list of apps includes it.
_OPENED = os.path.join(_HOME, "opened.txt")
_APPS = os.path.join(os.environ["XDG_DATA_HOME"], "applications")
os.makedirs(_APPS)
with open(os.path.join(_HOME, "smoke-chat"), "w") as _script:
    _script.write(f"#!/bin/sh\nprintf '%s|%s' \"$https_proxy\" \"$*\" > {_OPENED}\n")
os.chmod(os.path.join(_HOME, "smoke-chat"), 0o755)
with open(os.path.join(_APPS, "smoke-chat.desktop"), "w") as _entry:
    _entry.write("[Desktop Entry]\nType=Application\nName=Smoke Chat\n"
                 f"Exec={_HOME}/smoke-chat %U\nIcon=dialog-information\n")

from helloshard import (  # noqa: E402
    apps, autostart, dns, dns_state, events, finder, i18n, learned, memory, networks, problems, shaping,
    signin, skiplist, updates)
from helloshard.activity import LOG_MAX_ENTRIES  # noqa: E402
import helloshard.server as server_module  # noqa: E402
import helloshard.ui as ui  # noqa: E402
from helloshard.i18n import _  # noqa: E402
from helloshard.ui_activity import HIDDEN_ROW_BUDGET  # noqa: E402
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

updates.newer_version = lambda proxy=None: "9.9.9"
memory.GIVE_BACK_SECONDS = 1
_given_back, _give_back = [], memory.give_back
memory.give_back = lambda: _given_back.append(_give_back())
app = ui.HelloShardApp()
failed = True


_BEFORE_IGNORE = subprocess.run(
    ["gsettings", "get", "org.gnome.system.proxy", "ignore-hosts"],
    capture_output=True, text=True).stdout


def mode():
    return subprocess.run(["gsettings", "get", "org.gnome.system.proxy", "mode"],
                          capture_output=True, text=True).stdout.strip()


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        return listener.getsockname()[1]


def until(check, seconds=10):
    """Yield to the main loop until check() is true."""
    for _ in range(int(seconds * 10)):
        if check():
            return
        yield 100
    raise AssertionError("timed out")


def find_widget(widget, kind, text=None):
    child = widget.get_first_child()
    while child is not None:
        if isinstance(child, kind) and (text is None or getattr(child, "get_label", lambda: None)() == text):
            return child
        found = find_widget(child, kind, text)
        if found is not None:
            return found
        child = child.get_next_sibling()
    return None


def banner(window):
    return window.banner.get_title() if window.banner.get_revealed() else ""


def steps():
    yield from until(lambda: app.window is not None)
    w = app.window
    dialogs = w.get_visible_dialog
    yield from until(lambda: dialogs() is not None)
    dialogs().close()
    yield from until(lambda: ui.load_linux_settings()
                     and ui.load_linux_settings()["welcomed"])

    # Discoverable shortcuts and meaningful names on icon-only controls.
    yield from until(lambda: dialogs() is None)
    assert app.get_accels_for_action("win.shortcuts")
    assert app.get_accels_for_action("win.hide")
    assert not w.lookup_action("hide").get_enabled()
    w.lookup_action("shortcuts").activate(None)
    yield from until(lambda: dialogs() is not None)
    assert dialogs().get_title() == _("Keyboard Shortcuts")
    toggle = find_widget(dialogs(), Adw.ActionRow)
    assert Gtk.test_accessible_has_property(toggle, Gtk.AccessibleProperty.LABEL)
    # Adwaita 1.5 can ignore close() during the opening transition.
    yield 350
    dialogs().close()
    yield from until(lambda: dialogs() is None)
    for widget in (w.power, w.search, w.problems):
        assert Gtk.test_accessible_has_property(widget, Gtk.AccessibleProperty.LABEL)
    assert w.power.get_tooltip_text() == _("Start Proxy")
    assert w.status_title.get_accessible_role() == Gtk.AccessibleRole.STATUS
    w.lookup_action("find").activate(None)
    yield from until(lambda: w.stack.get_visible_child_name() == "activity")
    focus = w.get_focus()
    assert focus is w.search or (focus and focus.is_ancestor(w.search))
    w.lookup_action("page").activate(GLib.Variant("s", "home"))
    assert w.stack.get_visible_child_name() == "home"

    yield from until(lambda: not w.log_pages.get_mapped())
    # Repeats merge across UI ticks and count individually in diagnostics.
    warning = ("WARNING", "Repeated test warning")
    previous = sum(w.problems_seen.values())
    for tick in range(2):
        for event in range(600):
            w.proxy.log_q.put(warning)
        w._drain_log()
    assert w.log.get_item(0).count == 1200
    assert f"Activity rows: {w.log.get_n_items()} / 2,000" in w._diagnostic_report()
    assert sum(w.problems_seen.values()) == previous + 1200
    w.proxy.log_q.put(events.failed("wording.test", 443, TimeoutError("In any wording")))
    w._drain_log()
    assert w.problems_seen[problems.TIMEOUT] == 1
    report = w._diagnostic_report()
    assert "connection timeout ×1 (1 site; last under a minute ago)" in report and "In any wording" not in report
    assert "Secure DNS lookups: " in report and "Resources: " in report
    assert "Resources at most: " in report

    for index in range(LOG_MAX_ENTRIES + 3):
        w.proxy.log_q.put(events.connect(f"example{index}.test", 443))
    while not w.proxy.log_q.empty():
        w._drain_log()
    assert w.log.get_n_items() == LOG_MAX_ENTRIES
    assert w.log_list.get_model() is None
    assert w.problems_seen["activity events omitted"] == 3
    omitted = _("Too much activity to show. Older events left out: {count}").format(count=3)
    assert any(row.text == omitted for row in w.log)

    # Copy diagnostics counts the stored rows even if the filter hides them.
    w.search.set_text("absent-private-filter.test")
    w.problems.set_active(True)
    assert w.log_view.get_n_items() == 0
    reports = []
    w.get_clipboard = lambda: type("Clipboard", (), {"set": lambda _self, text: reports.append(text)})()
    w._copy_diagnostics()
    del w.get_clipboard
    assert "Activity rows: 2,000 / 2,000" in reports[0]
    assert "Activity capacity reached: Yes" in reports[0]
    assert ".test" not in reports[0] and omitted not in reports[0]
    w.search.set_text("")
    w.problems.set_active(False)

    # The list follows the language. A copied log is English for bug reports.
    cleared = []
    w.toasts.add_toast = cleared.append
    w.clear_log.emit("clicked")
    del w.toasts.add_toast
    assert w.log.get_n_items() == 0
    empty = w._diagnostic_report()
    assert "Activity rows: 0 / 2,000" in empty and "Activity capacity reached: No" in empty
    cleared[0].emit("button-clicked")
    assert "Activity capacity reached: Yes" in w._diagnostic_report()
    w.log.remove_all()
    assert not w.copy_log.get_sensitive() and not w.clear_log.get_sensitive()
    w.proxy.log_q.put(events.make("retry", host="words.test",
                                  method=shaping.name(shaping.SPLIT_NAME, 2),
                                  next=shaping.name(shaping.PIECES, 2)))
    w._drain_log()
    row = w.log.get_item(0)
    small = _("{method} ({size} B)").format(method=_("Small pieces"), size=2)
    assert row.text == _("{host}: {method} got no answer, trying {next}").format(
        host="words.test", method=_("Name split"), next=small)
    copied = []
    w.get_clipboard = lambda: type("Clipboard", (), {"set": lambda _self, text: copied.append(text)})()
    w.copy_log.emit("clicked")
    del w.get_clipboard
    assert copied[0].endswith(
        "words.test: Name split got no answer, trying Small pieces (2 B)"), copied
    assert w.clear_log.get_sensitive()
    w.log.remove_all()

    # Keep existing widgets for unchanged Activity and small hidden updates.
    w.stack.set_visible_child_name("activity")
    yield from until(w.log_pages.get_mapped)
    selection = w.log_list.get_model()
    assert selection is not None
    w.proxy.log_q.put(events.connect("before-hiding.test", 443))
    w._drain_log()
    yield from until(w.log_list.get_mapped)
    w.stack.set_visible_child_name("settings")
    yield from until(lambda: not w.log_pages.get_mapped())
    w.stack.set_visible_child_name("activity")
    yield from until(w.log_pages.get_mapped)
    assert w.log_list.get_model() == selection
    w.set_visible(False)
    yield from until(lambda: not w.log_pages.get_mapped())
    w.proxy.log_q.put(events.connect("reopen.test", 443))
    w._drain_log()
    assert w.log_list.get_model() == selection
    assert w.log_view.get_item(0).site == "reopen.test"
    w.present()
    yield from until(w.log_list.get_mapped)
    assert w.log_list.get_model().get_item(0).site == "reopen.test"
    assert w.log_list.get_model().get_item(1).site == "before-hiding.test"

    # The budget resets per visit and accumulates across drain ticks.
    w.stack.set_visible_child_name("home")
    yield from until(lambda: not w.log_pages.get_mapped())
    for index in range(HIDDEN_ROW_BUDGET):
        w.proxy.log_q.put(events.connect(f"small{index}.test", 443))
        w._drain_log()
    assert w.log_list.get_model() == selection
    w.proxy.log_q.put(events.connect("over-budget.test", 443))
    w._drain_log()
    assert w.log_list.get_model() is None
    assert w.log_view.get_item(0).site == "over-budget.test"
    w.stack.set_visible_child_name("activity")
    yield from until(w.log_list.get_mapped)
    assert w.log_list.get_model().get_item(0).site == "over-budget.test"

    # Keep GTK tracking the reader's position while new rows arrive.
    for index in range(100):
        w.proxy.log_q.put(events.connect(f"older{index}.test", 443))
    w._drain_log()
    adjustment = w.log_list.get_vadjustment()
    yield from until(lambda: adjustment.get_upper() > adjustment.get_page_size() > 0)
    adjustment.set_value(adjustment.get_upper() / 2)
    selection = w.log_list.get_model()
    w.stack.set_visible_child_name("home")
    yield from until(lambda: not w.log_pages.get_mapped())
    w.proxy.log_q.put(events.connect("while-scrolled.test", 443))
    w._drain_log()
    assert w.log_list.get_model() == selection
    w.stack.set_visible_child_name("activity")
    yield from until(w.log_list.get_mapped)
    assert adjustment.get_value() > 0
    w.log.remove_all()

    # A row with a menu is taller than its text; the icon and time stay level.
    w.proxy.log_q.put(events.connect("level.test", 443))
    w._drain_log()
    site = w.log.get_item(0).text
    w.stack.set_visible_child_name("activity")
    yield from until(lambda: (label := find_widget(w.log_pages, Gtk.Label, site))
                     and label.get_height() > 0)
    row = find_widget(w.log_pages, Gtk.Label, site).get_parent()
    assert row.more.get_visible()
    # A site has a named, focusable button before it has a menu. Keyboard
    # activation must create the same actions as opening the popup directly.
    more = row.more
    assert more.get_popover() is None and more.get_menu_model() is None
    assert Gtk.test_accessible_has_property(more, Gtk.AccessibleProperty.LABEL)
    assert more.grab_focus()
    more.activate()
    yield from until(lambda: more.get_popover() and more.get_popover().get_mapped())

    def menu_actions(button):
        menu = button.get_menu_model()
        return [(menu.get_item_attribute_value(i, "action", None).unpack(),
                 menu.get_item_attribute_value(i, "target", None).unpack())
                for i in range(menu.get_n_items())]

    assert menu_actions(more) == [("win.test-site", "level.test"),
                                  ("win.skip-site", "level.test")]
    original = more.get_popover()
    more.popdown()
    yield from until(lambda: not original.get_mapped())
    more.popup()
    yield from until(original.get_mapped)
    assert more.get_popover() == original
    more.popdown()
    yield from until(lambda: not original.get_mapped())
    middles = []
    for part in (row.icon, row.text, row.time):
        found, bounds = part.compute_bounds(row)
        assert found
        middles.append(bounds.get_y() + bounds.get_height() / 2)
    assert max(middles) - min(middles) <= 2, middles
    # Discard the menu when GTK releases the row, even while it is open.
    more.popup()
    yield from until(original.get_mapped)
    w.log.remove_all()
    yield from until(lambda: more.get_popover() is None and not original.get_mapped())
    w.proxy.log_q.put(events.connect("2001:db8::5", 443))
    w._drain_log()
    text = w.log.get_item(0).text
    yield from until(lambda: (label := find_widget(w.log_pages, Gtk.Label, text))
                     and label.get_mapped())
    button = find_widget(w.log_pages, Gtk.Label, text).get_parent().more
    assert button.get_menu_model() is None
    button.popup()
    yield from until(lambda: button.get_popover() and button.get_popover().get_mapped())
    assert menu_actions(button) == [("win.skip-site", "2001:db8::5")]
    button.popdown()
    w.stack.set_visible_child_name("home")
    w.log.remove_all()

    w.set_url.set_text("https://resolver.test?key=private-query")
    assert "resolver.test" in w.row_dns.get_subtitle()
    assert "private-query" not in w.row_dns.get_subtitle()
    w.set_url.set_text("")

    # Your own proxy is set aside while on. Home says so, not only Activity.
    own = Gio.Settings.new("org.gnome.system.proxy.http")
    own.set_string("host", "proxy.work")
    own.set_int("port", 3128)
    Gio.Settings.new("org.gnome.system.proxy").set_string("mode", "manual")
    Gio.Settings.sync()
    toast, said = w._toast, []
    w._toast = lambda text, seconds=4: said.append(text)
    w.set_port.set_value(free_port())
    w.lookup_action("toggle").activate(None)
    yield from until(lambda: w.state == ui.ON)
    assert said == [_("Your own proxy is paused")]
    w._on_toggle()
    yield from until(lambda: w.state == ui.OFF)
    assert mode() == "'manual'" and own.get_string("host") == "proxy.work"
    for key in ("host", "port"):
        own.reset(key)
    Gio.Settings.new("org.gnome.system.proxy").reset("mode")
    Gio.Settings.sync()
    said.clear()

    w.set_port.set_value(free_port())
    w.lookup_action("toggle").activate(None)
    assert not app.lookup_action("proxy").get_enabled()
    yield from until(lambda: w.state == ui.ON)
    assert app.lookup_action("proxy").get_enabled()
    assert mode() == "'manual'"
    assert not said, "no proxy of your own was set"
    w._toast = toast
    assert w.running_with.fallback is False, "ordinary DNS must be off by default"

    assert w.power.get_tooltip_text() == _("Stop Proxy")
    w._compact_stats(True)
    assert w.stats.get_child().get_orientation() == Gtk.Orientation.VERTICAL
    assert w.stat_total.get_parent().get_orientation() == Gtk.Orientation.HORIZONTAL
    w._compact_stats(False)
    assert w.stats.get_child().get_orientation() == Gtk.Orientation.HORIZONTAL

    # Network changes and resume must refresh DNS without cycling the proxy.
    session = w.proxy.started_at
    monitor = Gio.NetworkMonitor.get_default()
    for available in (False, True):
        dns_state.cache_put("switch.test", "192.0.2.1", 600)
        dns_state.neg_cache_put("absent.test", "nxdomain", 600)
        monitor.emit("network-changed", available)
        assert dns_state.cache_get("switch.test") is None
        assert dns_state.neg_cache_get("absent.test") is None
    dns_state.note_doh(False)
    offset = networks.suspended_seconds
    try:
        networks.suspended_seconds = lambda: offset() + 60
        w._tick()
        assert dns_state.secure_dns_failures() == 0
    finally:
        networks.suspended_seconds = offset
        w._sleep_offset = offset()
        dns_state.clear_caches()
    assert w.proxy.started_at == session and mode() == "'manual'"

    # A network with a sign-in page: offer ordinary DNS, never switch unasked.
    opened, notes = [], []
    w._open_sign_in_page = lambda: opened.append(True)
    w.is_active = lambda: False
    send, withdraw = app.send_notification, app.withdraw_notification
    app.send_notification = lambda name, note: notes.append(name)
    app.withdraw_notification = lambda name: notes.append(f"-{name}")
    online = threading.Event()
    signin.CHECK_EVERY, real_check = 0.1, signin.CHECK_EVERY
    server_module.secure_dns_works = lambda url=None: online.is_set()
    w._sign_in_reported = lambda: True
    yield from until(lambda: banner(w) == _("This network wants you to sign in"))
    assert notes == ["sign-in"] and not w.proxy.signing_in
    for answer in ("cancel", "open"):
        app.lookup_action("sign-in").activate(None)
        yield from until(lambda: dialogs() is not None)
        yield 350
        prompt = dialogs()
        prompt.set_close_response(answer)
        prompt.close()
        yield from until(lambda: dialogs() is None)
        assert w.proxy.signing_in == bool(opened) == (answer == "open")
    assert banner(w) == _("Secure DNS is off while you sign in to this network")
    assert w.row_dns.get_subtitle() == _("Ordinary, until you are signed in")
    assert "signing in to a network" in w._diagnostic_report()
    assert notes == ["sign-in", "-sign-in"]
    w._banner_action()
    assert not w.proxy.signing_in
    yield from until(lambda: banner(w) == _("This network wants you to sign in"))
    w.proxy.begin_sign_in(expected=True)
    yield from until(lambda: w._signing_in)
    # Resume with the same portal still advertised. Require fresh consent
    # without restarting the proxy or silently reopening the browser.
    clock = signin._boottime
    try:
        signin._boottime = lambda: clock() + 30
        yield from until(lambda: banner(w) == _("This network wants you to sign in"))
        assert not w.proxy.signing_in and w.row_dns.get_subtitle() == _("Secure")
        assert opened == [True] and w.proxy.started_at == session
    finally:
        signin._boottime = clock
    w.proxy.begin_sign_in(expected=True)
    yield from until(lambda: w._signing_in)
    online.set()                        # secure DNS answers: signed in
    yield from until(lambda: not w._signing_in)
    yield 300                           # the desktop has not noticed yet
    assert banner(w) != _("This network wants you to sign in")
    w._sign_in_reported = lambda: False
    yield from until(lambda: not w._needs_sign_in)
    assert w.row_dns.get_subtitle() == _("Secure")
    assert w.proxy.started_at == session and mode() == "'manual'"
    signin.CHECK_EVERY = real_check
    app.send_notification, app.withdraw_notification = send, withdraw
    del w._sign_in_reported, w._open_sign_in_page, w.is_active

    # HTTPS can be changed independently of the HTTP proxy.
    yield from until(lambda: not w._proxy_taken_over())
    https = w._system_proxy[2]
    original_host = https.get_string("host")
    https.set_string("host", "other.test")
    yield from until(w._proxy_taken_over)
    report = w._diagnostic_report()
    assert "GNOME HTTP/HTTPS proxy: changed" in report and "other.test" not in report
    https.set_string("host", original_host)
    yield from until(lambda: not w._proxy_taken_over())
    for verbose in (True, False):
        w.settings["verbose"] = verbose
        w.proxy.log_q.put(events.failed("hidden.test", 443, ConnectionRefusedError("refused")))
        w._drain_log()
    assert w.problems_seen[problems.REFUSED] == 2
    report = w._diagnostic_report()
    assert "hidden.test" not in report and "connection refused ×2 (1 site; last " in report

    w.set_frag.set_value(5)
    report = w._diagnostic_report()
    assert "Pending restart: yes" in report
    assert f"piece size {w.running_with.fragment}" in report
    yield from until(lambda: banner(w) == _("Restart the proxy to use your new settings"))
    w._banner_action()
    yield from until(lambda: w.state == ui.ON and w.running_with.fragment == 5)

    w.set_method.set_selected(shaping.RECORDS)
    assert not w.set_frag.get_visible()
    yield from until(lambda: banner(w) == _("Restart the proxy to use your new settings"))
    w._banner_action()
    yield from until(lambda: w.state == ui.ON
                     and w.running_with.method == shaping.RECORDS)
    assert _("Record split") in w.row_frag.get_subtitle()
    assert w.set_method.get_subtitle() == _("Record split")
    assert w.method_note.get_label() == shaping.explanation(shaping.RECORDS)

    # Exercise the real verdict and dialog with controlled replies.
    tested_dns = []

    def replies(*working):
        def find(name, secure, *args, report, **kwargs):
            tested_dns.append((secure, *args))
            attempts = []
            for method, frag in finder.candidates(secure):
                ok = method in working
                row = finder.Attempt(method, frag, ok, 0.2,
                                        "" if ok else "reset", 302 if ok else 0)
                report(row)
                attempts.append(row)
            return attempts
        finder.find = find

    w.lookup_action("find-what-works").activate(None)
    yield from until(lambda: dialogs() is not None)
    dialog = dialogs()
    yield 300
    entry = find_widget(dialog, Adw.EntryRow)
    use = find_widget(dialog, Gtk.Button, _("Use This Method"))
    check = _("Open the page in your browser to check access.")
    method_title = _("The site’s home address replied with “{method}”")

    def verify_result(methods, title, detail, offer=False):
        replies(*methods)
        entry.set_text("https://Blocked.example/page?private")
        entry.emit("entry-activated")
        assert w.get_focus().has_css_class("test-progress")
        yield from until(lambda: entry.get_sensitive())
        assert entry.get_text() == "blocked.example"
        result = w.get_focus()
        assert result and result.has_css_class("test-result")
        assert Gtk.test_accessible_has_property(result, Gtk.AccessibleProperty.LABEL)
        assert find_widget(result, Gtk.Label, title)
        assert find_widget(result, Gtk.Label, detail)
        assert use.is_ancestor(result) and use.get_visible() == offer

    # A mistake is explained in the dialog, where it can be seen.
    entry.set_text("not a site")
    entry.emit("entry-activated")
    assert find_widget(dialog, Gtk.Label, _("Enter a site name, such as example.org"))
    assert entry.has_css_class("error") and entry.get_sensitive()

    yield from verify_result((finder.DIRECT, finder.ORDINARY),
                             _("The site’s home address replied without HelloShard"),
                             _("This checks the home address only. Other pages, sign-in and media can behave differently."))
    yield from verify_result((finder.DIRECT,),
                             _("The site’s home address replied without splitting"),
                             _("The test with your DNS settings got a reply. The test without HelloShard failed. Open the page in your browser to check access."))
    yield from verify_result((finder.ORDINARY,),
                             _("The site’s home address replied only without HelloShard"),
                             _("Check your resolver settings and try again."))
    # Pending settings must not describe the active session or change its DNS test.
    w.set_method.set_selected(shaping.SPLIT_NAME)
    w.set_url.set_text("https://pending.test/profile")
    assert w.running_with.method == shaping.RECORDS
    # Name split ranks first, but Record split is already in use and replied too.
    yield from verify_result((shaping.SPLIT_NAME, shaping.RECORDS),
                             method_title.format(method=_("Record split")),
                             _("This is your current method.") + " " + check)
    yield from verify_result((shaping.SPLIT_NAME,),
                             method_title.format(method=_("Name split")), check, offer=True)
    assert tested_dns[-1] == (True, "", False)
    w.set_url.set_text("")
    w.set_method.set_selected(shaping.AUTO)
    yield from verify_result((shaping.RECORDS_PIECES,),
                             method_title.format(method=shaping.describe(shaping.RECORDS_PIECES, 2)),
                             check, offer=True)
    assert learned.shared().get("blocked.example") is None
    w.set_method.set_selected(shaping.SPLIT_NAME)
    yield from verify_result((shaping.SPLIT_NAME,),
                             method_title.format(method=_("Name split")), check, offer=True)
    # A result offered on a previous link must not change the new session.
    monitor.emit("network-changed", True)
    use.emit("clicked")
    assert find_widget(dialog, Gtk.Label, _("Connection changed"))
    assert not use.get_visible() and w.running_with.method == shaping.RECORDS
    yield from verify_result((shaping.SPLIT_NAME,),
                             method_title.format(method=_("Name split")), check, offer=True)
    use.emit("clicked")
    yield from until(lambda: w.state == ui.ON
                     and w.running_with.method == shaping.SPLIT_NAME)
    assert not w.set_learned.get_visible()

    # Automatic: Find What Works fills its memory, and Settings can empty it.
    w.set_method.set_selected(shaping.AUTO)
    assert w.set_frag.get_visible() and w.set_learned.get_visible()
    assert not w.forget.get_sensitive()
    w._banner_action()
    yield from until(lambda: w.state == ui.ON
                     and w.running_with.method == shaping.AUTO)
    assert w.row_frag.get_subtitle() == _("Automatic")
    w.lookup_action("find-what-works").activate(None)
    yield from until(lambda: dialogs() is not None)
    dialog = dialogs()
    yield 300
    entry = find_widget(dialog, Adw.EntryRow)
    use = find_widget(dialog, Gtk.Button, _("Use This Method"))
    yield from verify_result((shaping.RECORDS,),
                             method_title.format(method=_("Record split")),
                             _("Automatic now uses this method for {site}.").format(
                                 site="blocked.example") + " " + check)
    assert learned.shared().get("blocked.example") == (shaping.RECORDS, 0)
    # A pending verdict must not teach Automatic after a network change.
    replies(shaping.PIECES)
    entry.set_text("transition.test")
    entry.emit("entry-activated")
    monitor.emit("network-changed", True)
    yield from until(lambda: entry.get_sensitive())
    assert find_widget(dialog, Gtk.Label, _("Connection changed"))
    assert not use.get_visible() and learned.shared().get("transition.test") is None
    # Keep both direct HTTP statuses visible. A refusal must not teach Automatic.
    def mixed(name, *args, report, **kwargs):
        rows = []
        for m, f in finder.candidates(True):
            denied = m == finder.ORDINARY
            row = finder.Attempt(m, f, not denied, 0.2, "http" if denied else "",
                                    403 if denied else 200, "http")
            report(row)
            rows.append(row)
        return rows

    finder.find = mixed
    entry.set_text("comparison.test")
    entry.emit("entry-activated")
    yield from until(lambda: entry.get_sensitive())
    mixed_title = _("Without HelloShard: HTTP {outside} · With your DNS settings: HTTP {direct}").format(
        outside=403, direct=200)
    assert find_widget(dialog, Gtk.Label, mixed_title)
    assert not use.get_visible() and learned.shared().get("comparison.test") is None

    for phase, heading, subtitle in (
        ("tls", _("The secure handshake timed out"), _("Timed out during TLS")),
        ("http", _("TLS succeeded, but no valid HTTP reply arrived"),
         _("Timed out waiting for HTTP")),
    ):
        def stalled(name, *args, report, stage=phase, **kwargs):
            rows = [finder.Attempt(m, f, False, 8, finder.TIMEOUT, stage=stage)
                    for m, f in finder.candidates(True)]
            for row in rows:
                report(row)
            return rows

        finder.find = stalled
        entry.set_text("slow.test")
        entry.emit("entry-activated")
        yield from until(lambda: entry.get_sensitive())
        assert find_widget(dialog, Gtk.Label, heading)
        assert find_widget(dialog, Gtk.Label, subtitle)
        assert not use.get_visible()

    def unavailable(*args, **kwargs):
        raise dns._secure_dns_error("dns.test")

    # A page that stops arriving is not a success, even though the site replied.
    finder.find = lambda name, *a, report=None, **k: [
        (report(r), r)[1] for r in (
            finder.Attempt(m, f, False, 5, finder.CUT_OFF, 200, "page", 16384)
            for m, f in finder.candidates(True))]
    entry.emit("entry-activated")
    yield from until(lambda: entry.get_sensitive())
    assert find_widget(dialog, Gtk.Label, _("The connection was cut off partway"))
    assert find_widget(dialog, Gtk.Label, _("Cut off after {size} KB").format(size=16))
    finder.find = unavailable
    entry.set_text("dns.test")
    entry.emit("entry-activated")
    yield from until(lambda: entry.get_sensitive())
    assert find_widget(dialog, Gtk.Label, _("Secure DNS lookup failed"))
    assert not use.get_visible()

    def without_network(*args, **kwargs):
        raise dns._no_network_error("dns.test")

    finder.find = without_network
    entry.emit("entry-activated")
    yield from until(lambda: entry.get_sensitive())
    assert find_widget(dialog, Gtk.Label, _("No network connection"))
    assert not use.get_visible()

    # Never learn or suggest a method from a rate limit.
    # The answer waits until the user has pressed Tab on the drawn dialog.
    tabbed = threading.Event()

    def limited(name, *_args, report=None, **_kwargs):
        tabbed.wait(10)
        rows = [finder.Attempt(m, f, False, 0.1, "http", 429)
                for m, f in finder.candidates(True)]
        for row in rows:
            report(row)
        return rows

    finder.find = limited
    entry.set_text("limited.test")
    entry.emit("entry-activated")
    assert w.get_focus().has_css_class("test-progress")
    yield from until(lambda: w.get_focus().get_mapped())
    assert w.get_focus().has_css_class("test-progress")
    assert w.child_focus(Gtk.DirectionType.TAB_FORWARD)
    moved_to = w.get_focus()
    assert moved_to and moved_to.get_mapped() and moved_to.is_ancestor(dialog)
    assert not moved_to.has_css_class("test-progress")
    tabbed.set()
    title = _("Server replied with HTTP {status}").format(status=429)
    yield from until(lambda: find_widget(dialog, Gtk.Label, title) is not None)
    assert not find_widget(dialog, Gtk.Button, _("Use This Method")).get_visible()
    assert learned.shared().get("limited.test") is None
    assert w.get_focus() is moved_to
    dialog.close()
    yield from until(lambda: w.forget.get_sensitive())
    assert "1" in w.set_learned.get_subtitle()
    w.forget.emit("clicked")
    yield from until(lambda: not w.forget.get_sensitive())
    assert len(learned.shared()) == 0

    w._dns_blocked = True
    w._refresh_banner()
    assert _("Secure DNS cannot be reached, so sites may not load") == banner(w)
    w._dns_blocked = False

    # A failed check says so, and turning the proxy on tries again through it.
    asked = []

    def blocked(proxy=None):
        asked.append(proxy)
        raise updates.CheckFailed("URLError")

    working, updates.newer_version = updates.newer_version, blocked
    w._check_updates()
    failed = _("Could not check. HelloShard tries again when you turn the proxy on")
    yield from until(lambda: w.set_updates.get_subtitle() == failed)
    assert asked[-1] == (w.proxy.addr if w.state == ui.ON else None)
    updates.newer_version = working
    w._check_updates()
    # The banner may already show 9.9.9 from the check at start.
    yield from until(lambda: w.set_updates.get_subtitle() != failed and "9.9.9" in banner(w))
    assert banner(w) == (_("HelloShard {version} arrives with your next software updates")
                         if updates.comes_with_system_updates()
                         else _("HelloShard {version} is available")).format(version="9.9.9")

    # A direct check that fails after the proxy came on is repeated through it.
    state, asked, turned_on = w.state, [], threading.Event()

    def blocked_directly(proxy=None):
        asked.append(proxy)
        if proxy is None:
            turned_on.wait(10)
            raise updates.CheckFailed("URLError")
        return "9.9.9"

    updates.newer_version = blocked_directly
    w.state = ui.OFF
    w._check_updates()
    w.state = ui.ON
    turned_on.set()
    yield from until(lambda: len(asked) >= 2)
    yield 200
    assert asked[0] is None and asked[1] == w.proxy.addr
    assert w.set_updates.get_subtitle() != failed
    w.state, updates.newer_version = state, working

    w.set_login.set_active(True)
    assert autostart.is_enabled()
    w.set_login.set_active(False)
    assert not autostart.is_enabled()

    if apps.available():
        # Add the stand-in app through the chooser, open it through
        # HelloShard, switch on the Chromium option, and remove it.
        dialog = w.choose_app()
        yield 300
        listbox = find_widget(dialog, Gtk.ListBox)
        row = listbox.get_first_child()
        while row is not None and getattr(row, "app_info", None) is not None \
                and row.app_info.get_id() != "smoke-chat.desktop":
            row = row.get_next_sibling()
        assert row is not None and row.app_info.get_id() == "smoke-chat.desktop"
        listbox.emit("row-activated", row)
        yield from until(lambda: len(w.app_rows) == 1)
        (launcher,) = apps.added()
        assert (launcher.opens, launcher.name, launcher.chromium) == (
            "smoke-chat.desktop", "Smoke Chat", False)
        w._open_added(launcher)
        yield from until(lambda: os.path.exists(_OPENED) and os.path.getsize(_OPENED), 20)
        with open(_OPENED) as opened:
            given = opened.read()
        assert given == f"http://127.0.0.1:{w.running_with.port}|", given
        find_widget(w.app_rows[0], Adw.SwitchRow).set_active(True)
        assert apps.added()[0].chromium
        os.remove(_OPENED)
        w._open_added(apps.added()[0])
        yield from until(lambda: os.path.exists(_OPENED) and os.path.getsize(_OPENED), 20)
        with open(_OPENED) as opened:
            given = opened.read()
        assert f"|--proxy-server=http://127.0.0.1:{w.running_with.port} " \
            "--proxy-bypass-list=localhost;127.0.0.0/8;::1;*.local;" in given, given
        w._remove_app(apps.added()[0])
        assert apps.added() == [] and w.app_rows == []

    # Sites that skip HelloShard go into GNOME's exceptions at once.
    def ignored():
        return subprocess.run(["gsettings", "get", "org.gnome.system.proxy", "ignore-hosts"],
                              capture_output=True, text=True).stdout
    before = _BEFORE_IGNORE
    assert "'192.168.0.0/16'" in ignored() and "'localhost'" in ignored()
    assert not w.skip_site("not a site")
    assert w.skip_site("https://MyBank.example/login")
    yield from until(lambda: "'*.mybank.example'" in ignored())
    assert "'mybank.example'" in ignored() and w.skip_sites == ["mybank.example"]
    assert skiplist.load() == ["mybank.example"]
    w.set_skip_local.set_active(False)
    yield from until(lambda: "'192.168.0.0/16'" not in ignored())
    w.set_skip_local.set_active(True)
    yield from until(lambda: "'192.168.0.0/16'" in ignored())
    # From Activity: the site a line is about, and the menu's action.
    for event, site in (
            (events.connect("news.example", 443), "news.example"),
            (events.connect("news.example", 8443), "news.example"),
            (events.connect("2001:db8::5:6", 443), "2001:db8::5:6"),
            (events.make("retry_failed", host="news.example", method="Name split",
                         next="Record split"), "news.example"),
            (events.make("method", method="Name split"), None),
            (("DEBUG", "accept: transient error 4, continuing"), None)):
        for w.settings["verbose"] in (True, False):
            if event[0] != "DEBUG" or w.settings["verbose"]:
                w.proxy.log_q.put(event)
                w._drain_log()
                assert w.log.get_item(0).site == site, event
    # A list that cannot be saved is not reported as saved.
    save, toast, said = skiplist.save, w._toast, []

    def full_disk(_sites):
        raise OSError(28, "No space left on device")
    skiplist.save, w._toast = full_disk, lambda text, seconds=4: said.append(text)
    assert not w.skip_site("example.org") and len(said) == 1
    assert w.skip_sites == ["mybank.example"]
    skiplist.save, w._toast = save, toast
    w.lookup_action("test-site").activate(GLib.Variant("s", "news.example"))
    yield from until(lambda: dialogs() is not None)
    assert find_widget(dialogs(), Adw.EntryRow).get_text() == "news.example"
    w.lookup_action("find-what-works").activate(None)       # no second one on top
    yield 100
    assert find_widget(dialogs(), Adw.EntryRow).get_text() == "news.example"
    yield 350                   # as above, for Adwaita 1.5
    dialogs().force_close()
    yield from until(lambda: dialogs() is None)
    w.lookup_action("skip-site").activate(GLib.Variant("s", "news.example"))
    yield from until(lambda: "'news.example'" in ignored())
    w.unskip_site("news.example")
    w.unskip_site("mybank.example")
    yield from until(lambda: "mybank" not in ignored() and "news" not in ignored())
    assert w.skip_rows == []

    # GNOME's quick settings toggle, over D-Bus as the shell extension does.
    bus = app.get_dbus_connection()
    path = app.get_dbus_object_path()
    replies = []

    def actions(method, args, reply_type):
        def done(conn, result):
            try:
                replies.append(conn.call_finish(result))
            except GLib.Error as exc:
                replies.append(exc)
        bus.call(app.get_application_id(), path, "org.gtk.Actions", method, args,
                 GLib.VariantType(reply_type), 0, 5000, None, done)

    actions("DescribeAll", None, "(a{s(bgav)})")
    yield from until(lambda: replies)
    assert w.state == ui.ON and replies[0].unpack()[0]["proxy"][2] == [True]
    # An app's launcher asks for the port in use, which nobody else may set.
    actions("SetState", GLib.Variant("(sva{sv})", ("port", GLib.Variant("i", 1), {})), "()")
    yield from until(lambda: len(replies) == 2)
    asked = []
    threading.Thread(target=lambda: asked.append(apps.running_port()), daemon=True).start()
    yield from until(lambda: asked)
    assert asked == [w.proxy.port]
    # An external stop makes the Keep Running choice obsolete.
    w.close()
    yield from until(lambda: isinstance(dialogs(), Adw.AlertDialog))
    yield 350
    w.lookup_action("hide").activate(None)
    assert w.get_visible()
    actions("SetState", GLib.Variant("(sva{sv})", ("proxy", GLib.Variant("b", False), {})),
            "()")
    yield from until(lambda: w.state == ui.OFF)
    yield from until(lambda: dialogs() is None, seconds=2)
    assert mode() == "'none'" and w.get_visible()
    assert not app.lookup_action("proxy").get_state().get_boolean()
    assert app.lookup_action("port").get_state().get_int32() == 0
    actions("SetState", GLib.Variant("(sva{sv})", ("proxy", GLib.Variant("b", True), {})),
            "()")
    yield from until(lambda: w.state == ui.ON)
    assert app.lookup_action("proxy").get_state().get_boolean()
    w.lookup_action("hide").activate(None)
    assert not w.get_visible() and mode() == "'manual'"
    # Hidden ticks leave all three labels alone. Mapping must refresh them
    # synchronously, before another timer tick can mask a stale first frame.
    stats = (w.stat_uptime, w.stat_active, w.stat_total)
    for label in stats:
        label.set_label("stale")
    w._tick()
    assert all(label.get_label() == "stale" for label in stats)
    app.activate()
    assert w.get_mapped() and w.state == ui.ON
    assert all(label.get_label() != "stale" for label in stats)
    w.stat_active.set_label("stale")
    yield from until(lambda: w.stat_active.get_label() == str(w.proxy.connections[0]))
    w.lookup_action("hide").activate(None)
    # Turned off while hidden: the app quits, as nothing is left to show.
    finished, app.finish = [], lambda: finished.append(True)
    try:
        app.lookup_action("proxy").change_state(GLib.Variant("b", False))
        assert not app.lookup_action("proxy").get_enabled()
        yield from until(lambda: finished)
        assert app.lookup_action("proxy").get_enabled()
    finally:
        del app.finish
    w.set_visible(True)
    w.lookup_action("toggle").activate(None)
    yield from until(lambda: w.state == ui.ON)

    w._reset_settings()
    assert w.settings["welcomed"] and w.settings["fragment"] == 2
    assert w.settings["method"] == shaping.AUTO
    w._copy_diagnostics()

    # A proxy that dies while it is still starting is noticed once it is on.
    w.state = ui.STARTING
    w.proxy._unexpected_stop.set()
    w._tick()
    assert w.proxy.take_unexpected_stop()
    w.state = ui.ON

    w._on_toggle()
    yield from until(lambda: w.state == ui.OFF)
    assert mode() == "'none'"
    assert ignored() == before, (ignored(), before)

    # Language: the choice is saved, and Restart Now opens HelloShard again,
    # with the proxy back on if it was on.
    restarted = []
    os.execve = lambda path, args, env: restarted.append((args, env))
    codes = w.languages
    other = "de" if i18n.chosen_language() != "de" and _("Settings") != "Einstellungen" \
        else "ru"
    # Reset restored the default port, which a real desktop session may own.
    w.set_port.set_value(free_port())
    w.set_language.set_selected(codes.index(other))
    assert i18n.chosen_language() == other
    assert w.set_language.get_subtitle() == i18n.NAMES[other]
    assert w.language_note.get_visible()
    assert w.language_note.get_label() == _("Used when HelloShard opens again")
    w.lookup_action("toggle").activate(None)
    yield from until(lambda: w.state == ui.ON)
    w.restart_app()
    yield from until(lambda: restarted)
    assert w.state == ui.OFF and mode() == "'none'"
    assert restarted[0][0][-1] == "--turn-on"
    # The language of this run is not handed on: it would outlive the choice.
    assert i18n._WAS not in restarted[0][1]
    w.set_language.set_selected(0)
    assert not w.language_note.get_visible()
    assert i18n.chosen_language() == ""
    w.show_welcome()
    yield 500
    assert len(_given_back) > 1, "freed memory is not given back regularly"


def run(step=steps()):
    global failed
    try:
        GLib.timeout_add(next(step), run)
    except StopIteration:
        failed = False
        app.finish()
    except BaseException:
        traceback.print_exc()
        app.finish()
    return GLib.SOURCE_REMOVE


GLib.timeout_add(500, run)
app.run([])
print("interface test", "FAILED" if failed else "passed")
sys.exit(failed)

"""The Activity page: recent connections, their menus, and what can be copied."""
from __future__ import annotations

import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, GObject, Gtk, Pango  # noqa: E402

from helloshard import diagnostics, events, finder, learned, problems, skiplist  # noqa: E402
from helloshard.activity import LOG_MAX_ENTRIES  # noqa: E402
from helloshard.i18n import _  # noqa: E402
from helloshard.widgets import name_control, ON  # noqa: E402


# One tick handles at most this many queued events, and the list keeps only
# the newest entries, so a long or busy session stays responsive.
LOG_DRAIN_PER_TICK = 500

# Small updates cost less than rebuilding GTK's whole row cache on return.
# Bound the work per hidden interval, even if events arrive one at a time.
HIDDEN_ROW_BUDGET = 40

_LEVEL_ICONS = {
    "OK": ("object-select-symbolic", "success"),
    "CONN": ("network-transmit-receive-symbolic", "accent"),
    "WARNING": ("dialog-warning-symbolic", "warning"),
    "ERROR": ("dialog-error-symbolic", "error"),
}
_DEFAULT_ICON = ("dialog-information-symbolic", "dim-label")


class LogEntry(GObject.Object):
    def __init__(self, level, text, english, count=1, site=None):
        super().__init__()
        self.level = level
        self.text = text
        self.english = english  # what is copied, for bug reports
        self.count = count
        self.site = site        # what its menu is about, if it has one
        self.time = time.strftime("%H:%M:%S")


class ActivityPage:
    """Part of Window; see ui.py."""

    def _build_activity(self):
        self.log = Gio.ListStore(item_type=LogEntry)      # newest first
        self.log_filter = Gtk.CustomFilter.new(self._log_matches)
        self.log_view = Gtk.FilterListModel(model=self.log, filter=self.log_filter)
        self.log_view.connect("items-changed", lambda *_args: self._update_log_page())

        factory = Gtk.SignalListItemFactory()
        factory.connect("setup", self._setup_log_row)
        factory.connect("bind", self._bind_log_row)
        factory.connect("unbind", self._unbind_log_row)
        self.log_list = Gtk.ListView(factory=factory, show_separators=True, css_classes=["card"])
        self.log_list.update_property([Gtk.AccessibleProperty.LABEL], [_("Activity log")])

        self.search = Gtk.SearchEntry(placeholder_text=_("Search activity"), hexpand=True)
        name_control(self.search, _("Search activity"))
        self.search.connect("search-changed", lambda *_args: self._refilter())
        self.problems = Gtk.ToggleButton(icon_name="dialog-warning-symbolic",
                                         tooltip_text=_("Show Only Problems"))
        self.problems.connect("toggled", lambda *_args: self._refilter())
        self.copy_log = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text=_("Copy Log"))
        self.copy_log.connect("clicked", self._copy_log)
        self.clear_log = Gtk.Button(icon_name="user-trash-symbolic", tooltip_text=_("Clear Log"))
        self.clear_log.connect("clicked", self._clear_log)
        tools = Gtk.Box(spacing=6)
        tools.append(self.search)
        for widget in (self.problems, self.copy_log, self.clear_log):
            tools.append(name_control(widget))

        self.log_empty = Adw.StatusPage(icon_name="view-list-symbolic", vexpand=True)
        self.log_pages = Gtk.Stack(vexpand=True)
        self.log_pages.add_named(self.log_empty, "empty")
        self.log_pages.add_named(
            Gtk.ScrolledWindow(child=self.log_list, hscrollbar_policy=Gtk.PolicyType.NEVER),
            "list")
        self._hidden_rows = 0
        self.log_pages.connect("map", self._show_log_rows)
        self.log_pages.connect("unmap", self._hide_log_rows)
        self._update_log_page()

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=12,
                      margin_bottom=16, margin_start=16, margin_end=16)
        box.append(tools)
        box.append(self.log_pages)
        return Adw.Clamp(child=box, maximum_size=760)

    def _hide_log_rows(self, _pages):
        # Preserve GTK's scroll anchor if the reader left on an older entry.
        self._hidden_rows = None if self.log_list.get_vadjustment().get_value() > 0 else 0

    def _show_log_rows(self, _pages):
        if self.log_list.get_model() is None:
            self.log_list.set_model(Gtk.NoSelection(model=self.log_view))
        elif self._hidden_rows and self.log_view.get_n_items():
            self.log_list.scroll_to(0, Gtk.ListScrollFlags.NONE, None)

    def _drain_log(self):
        fresh = []
        omitted, runs = self.proxy.log_q.drain(LOG_DRAIN_PER_TICK)
        for event, count in runs:
            if event[0] in ("WARNING", "ERROR"):
                self._saw_problem(getattr(event, "problem", problems.OTHER), count,
                                  getattr(event, "fields", {}).get("host"))
            entry = self._wording(event)
            if entry is not None:
                fresh.append((*entry, count, self._site_of(event)))
        if omitted:
            # Put the notice after this batch so a full buffer cannot
            # immediately push it out of the visible history.
            self._saw_problem(problems.OMITTED, omitted)
            event = events.make("omitted", count=omitted)
            fresh.append((*self._wording(event), 1, None))
        if fresh:
            self._add_entries(fresh)

    def _saw_problem(self, kind, count, site=None):
        self.problems_seen[kind] += count
        self.problems_at[kind] = time.clock_gettime(time.CLOCK_BOOTTIME)
        if site:
            self.problem_sites[kind].add(site, count)

    def _wording(self, event):
        """(level, text, English text) to list, or None to leave the event out."""
        if self.settings["verbose"]:
            return (*event, event[1])
        english = events.shown(event)
        return english and (*events.shown(event, translate=True), english[1])

    def _log(self, kind, **fields):
        """Add a message of the window's own."""
        self.proxy.log_q.put(events.make(kind, **fields))
        self._drain_log()

    @staticmethod
    def _site_of(event):
        """The site an event offers a menu for, as the skip list spells it."""
        site = getattr(event, "site", None)
        return skiplist.clean(site) if site else None

    def _add_entries(self, entries):
        """Add (level, text, english, count, site) runs, oldest first. Repeats become one
        counted entry, since browsers open many connections to the same site."""
        newest = self.log.get_item(0)
        replace = 0
        added = []
        for level, text, english, count, site in entries:
            last = added[-1] if added else newest
            if last is not None and (last.level, last.text) == (level, text):
                merged = LogEntry(level, text, english, last.count + count, site)
                if added:
                    added[-1] = merged
                else:
                    added.append(merged)
                    replace = 1
            else:
                added.append(LogEntry(level, text, english, count, site))
        if (not self.log_pages.get_mapped() and self._hidden_rows is not None
                and self.log_list.get_model() is not None):
            self._hidden_rows += len(added)
            if self._hidden_rows > HIDDEN_ROW_BUDGET:
                self.log_list.set_model(None)
        self.log.splice(0, replace, added[::-1])
        excess = self.log.get_n_items() - LOG_MAX_ENTRIES
        if excess > 0:
            self.log.splice(LOG_MAX_ENTRIES, excess, [])

    def _log_matches(self, entry):
        if self.problems.get_active() and entry.level not in ("WARNING", "ERROR"):
            return False
        return self.search.get_text().strip().casefold() in entry.text.casefold()

    def _refilter(self):
        self.log_filter.changed(Gtk.FilterChange.DIFFERENT)
        self._update_log_page()

    def _update_log_page(self):
        if not hasattr(self, "log_pages"):
            return
        self.copy_log.set_sensitive(self.log_view.get_n_items() > 0)
        self.clear_log.set_sensitive(self.log.get_n_items() > 0)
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
        row.text.set_label(entry.text)
        row.count.set_label(f"×{entry.count}" if entry.count > 1 else "")
        row.time.set_label(entry.time)
        site = entry.site
        row.more.set_visible(site is not None)
        if site is not None:
            name_control(row.more, _("More options for {site}").format(site=site))
            # Build the menu on first use, keeping just the site as callback data.
            row.more.set_create_popup_func(ActivityPage._create_site_menu, site)

    @staticmethod
    def _unbind_log_row(_factory, item):
        # A recycled button must never act on the previous site.
        button = item.get_child().more
        button.set_create_popup_func(None)
        if button.get_popover() is not None:
            button.popdown()
            button.set_menu_model(None)

    @staticmethod
    def _create_site_menu(button, site):
        # GTK can call this again each time the same button opens.
        if button.get_popover() is not None:
            return
        menu = Gio.Menu()
        if finder.clean_site(site) is not None:
            item = Gio.MenuItem.new(_("Test {site}").format(site=site), None)
            item.set_action_and_target_value("win.test-site", GLib.Variant("s", site))
            menu.append_item(item)
        item = Gio.MenuItem.new(_("Skip HelloShard for {site}").format(site=site), None)
        item.set_action_and_target_value("win.skip-site", GLib.Variant("s", site))
        menu.append_item(item)
        button.set_menu_model(menu)

    def _copy_log(self, *_args):
        """Copy the listed entries, in English like the diagnostics."""
        entries = [self.log_view.get_item(i)
                   for i in range(self.log_view.get_n_items() - 1, -1, -1)]
        self.get_clipboard().set("\n".join(
            f"{e.time}  {e.level:<7}  {e.english}"
            + (f"  (×{e.count})" if e.count > 1 else "") for e in entries))
        self._toast(_("Log copied"))

    def _clear_log(self, *_args):
        cleared = list(self.log)
        self.log.remove_all()

        def undo(*_args):
            # Newer entries may have arrived in the meantime.
            self.log.splice(self.log.get_n_items(), 0,
                            cleared[:max(0, LOG_MAX_ENTRIES - self.log.get_n_items())])

        toast = Adw.Toast(title=_("Log cleared"), button_label=_("Undo"))
        toast.connect("button-clicked", undo)
        self.toasts.add_toast(toast)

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
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        return diagnostics.report(
            settings, bool(session.url), self.state == ON,
            total, self.problems_seen, toolkit,
            len(learned.shared()), matches=matches, pending=session != current,
            active=active, signing_in=self._signing_in, health=self.proxy.health(),
            usage=self.usage, ages={kind: now - at for kind, at in self.problems_at.items()},
            sites=self.problem_sites, activity_rows=self.log.get_n_items())

    def _copy_diagnostics(self, *_args):
        self._drain_log()
        self.get_clipboard().set(self._diagnostic_report())
        self._toast(_("Diagnostics copied"))

    def _on_find(self):
        self.stack.set_visible_child_name("activity")
        self.search.grab_focus()

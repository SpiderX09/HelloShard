"""Settings: apps that ignore the proxy."""
from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

from helloshard import APP_ID, apps  # noqa: E402
from helloshard.i18n import _  # noqa: E402
from helloshard.widgets import name_control  # noqa: E402


class AppsGroup:
    """Part of Window; see ui.py."""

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
            name_control(start, _("Open {app} through HelloShard").format(app=launcher.name))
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
        name_control(button, _("Remove {app} from your apps menu").format(app=launcher.name))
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
        name_control(search, _("Search apps"))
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
        listbox.set_placeholder(Gtk.Label(label=_("No Matches"), margin_top=18,
                                          margin_bottom=18, css_classes=["dim-label"]))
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

"""Settings: the sites that skip HelloShard."""
from __future__ import annotations

import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from helloshard import skiplist  # noqa: E402
from helloshard.i18n import _  # noqa: E402
from helloshard.widgets import mark_invalid  # noqa: E402


class SkipListGroup:
    """Part of Window; see ui.py."""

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
            mark_invalid(self.skip_entry, False)
        else:
            mark_invalid(self.skip_entry, True)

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

"""What the parts of the window share."""
from __future__ import annotations

from collections import namedtuple

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Gtk, Pango  # noqa: E402


# What a session depends on. Verbose logging applies at once instead.
Session = namedtuple("Session", "port fragment method secure url fallback")

OFF, STARTING, ON, STOPPING = "off", "starting", "on", "stopping"


def name_control(widget, name=None):
    """Give icon controls a name independent of hover help."""
    widget.update_property([Gtk.AccessibleProperty.LABEL], [name or widget.get_tooltip_text()])
    return widget


def mark_invalid(widget, invalid):
    """Show that a field needs correcting, to screen readers too."""
    (widget.add_css_class if invalid else widget.remove_css_class)("error")
    widget.update_state([Gtk.AccessibleState.INVALID],
                        [int(Gtk.AccessibleInvalidState.TRUE if invalid
                             else Gtk.AccessibleInvalidState.FALSE)])     # GTK wants an int


def pill(title, **kwargs):
    """A translated action must fit even when another page is visible."""
    label = Gtk.Label(label=title, wrap=True, justify=Gtk.Justification.CENTER,
                      wrap_mode=Pango.WrapMode.WORD_CHAR)
    return name_control(Gtk.Button(child=label, halign=Gtk.Align.CENTER,
                                   css_classes=["pill"], **kwargs), title)

"""Find What Works: the dialog that tests a site with every method."""
from __future__ import annotations

import locale
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk, Pango  # noqa: E402

from helloshard import apps, finder, learned, problems, shaping  # noqa: E402
from helloshard.i18n import _  # noqa: E402
from helloshard.widgets import mark_invalid, name_control, ON  # noqa: E402


class FindWhatWorks:
    """Part of Window; see ui.py."""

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
        name_control(progress, _("Testing…"))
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
                if reason in (problems.SITE_MISSING, problems.BAD_NAME):
                    text = _("DNS reported that this name does not exist. Check the spelling.")
                elif reason == problems.NO_ADDRESS:
                    text = _("DNS returned no IPv4 or IPv6 address for this name.")
                elif reason == problems.SECURE_DNS:
                    title = _("Secure DNS lookup failed")
                    text = _("Check your connection and resolver settings. No connection methods were tested.")
                elif reason == problems.NO_NETWORK:
                    title = _("No network connection")
                    text = _("Connect to a network, then test again. No connection methods were tested.")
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
            name_control(outcome, f"{title}. {text}" if text else title)
            outcome.set_visible(True)
            # Keep the user's place if they navigated away while testing.
            if self.get_focus() is progress:
                outcome.grab_focus()
            progress.set_visible(False)

        def run_test(*_args):
            name = finder.clean_site(site.get_text())
            if name is None:
                mark_invalid(site, True)
                test.remove_css_class("suggested-action")     # it would turn red
                # Here, as a toast would be behind this dialog.
                results.set_visible(False)
                present_result(_("Enter a site name, such as example.org"), "", False)
                return
            mark_invalid(site, False)
            test.add_css_class("suggested-action")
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

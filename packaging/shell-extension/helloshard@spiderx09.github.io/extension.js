// HelloShard's Quick Settings toggle. It holds no proxy logic: it shows and
// sets the "proxy" action that the HelloShard app exports on D-Bus, and
// starts HelloShard in the background when it is not running.
// SPDX-License-Identifier: MIT

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Shell from 'gi://Shell';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {QuickMenuToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';
import {Extension, gettext as _} from 'resource:///org/gnome/shell/extensions/extension.js';

const APP_ID = 'io.github.SpiderX09.HelloShard';
const APP_PATH = '/io/github/SpiderX09/HelloShard';
const ACTIONS = 'org.gtk.Actions';
const ACTION = 'proxy';

const ProxyToggle = GObject.registerClass({
    Signals: {'proxy-changed': {param_types: [GObject.TYPE_BOOLEAN]}},
}, class ProxyToggle extends QuickMenuToggle {
    _init(icon) {
        super._init({title: 'HelloShard', gicon: icon, toggleMode: false});
        this._on = false;

        this.menu.setHeader(icon, 'HelloShard');
        const open = new PopupMenu.PopupMenuItem(_('Open HelloShard'));
        open.connect('activate', () => this._openApp());
        this.menu.addMenuItem(open);

        this.connect('clicked', () => this._toggle());
        this._watch = Gio.bus_watch_name(Gio.BusType.SESSION, APP_ID,
            Gio.BusNameWatcherFlags.NONE,
            () => this._appeared(), () => this._vanished());
        this._changed = Gio.DBus.session.signal_subscribe(APP_ID, ACTIONS,
            'Changed', APP_PATH, null, Gio.DBusSignalFlags.NONE,
            (_conn, _sender, _path, _iface, _signal, params) => {
                const state = params.deepUnpack()[2][ACTION];
                if (state !== undefined)
                    this._show(state.unpack());
            });
        this._show(false);
    }

    _appeared() {
        Gio.DBus.session.call(APP_ID, APP_PATH, ACTIONS, 'Describe',
            new GLib.Variant('(s)', [ACTION]), new GLib.VariantType('((bgav))'),
            Gio.DBusCallFlags.NONE, -1, null, (conn, result) => {
                try {
                    const [, , state] = conn.call_finish(result).deepUnpack()[0];
                    this._show(state.length > 0 && state[0].unpack());
                } catch (e) {
                    // A HelloShard older than 2.9 has no such action.
                    this._show(false);
                }
            });
    }

    _vanished() {
        this._show(false);
    }

    _show(on) {
        this._on = on;
        this.checked = on;
        this.subtitle = on ? _('Proxy is on') : _('Proxy is off');
        this.emit('proxy-changed', on);
    }

    _toggle() {
        this.checked = this._on;    // until HelloShard reports the change
        // Ask HelloShard even when it seems not to run: it may have just
        // started. Only if nothing answers, start it.
        Gio.DBus.session.call(APP_ID, APP_PATH, ACTIONS, 'SetState',
            new GLib.Variant('(sva{sv})', [ACTION, new GLib.Variant('b', !this._on), {}]),
            null, Gio.DBusCallFlags.NO_AUTO_START, -1, null, (conn, result) => {
                try {
                    conn.call_finish(result);
                } catch (e) {
                    if (e.matches(Gio.DBusError, Gio.DBusError.SERVICE_UNKNOWN) ||
                        e.matches(Gio.DBusError, Gio.DBusError.NAME_HAS_NO_OWNER))
                        this._startApp();
                    else
                        logError(e, 'HelloShard');
                }
            });
    }

    _startApp() {
        // Starts the proxy without a window, as at login.
        try {
            const proc = Gio.Subprocess.new(['helloshard', '--background'],
                Gio.SubprocessFlags.NONE);
            proc.wait_async(null, (p, result) => {
                try {
                    p.wait_finish(result);
                } catch (e) {
                    logError(e, 'HelloShard');
                }
            });
        } catch (e) {
            logError(e, 'HelloShard');
            this._openApp();
        }
    }

    _openApp() {
        const app = Shell.AppSystem.get_default().lookup_app(`${APP_ID}.desktop`);
        if (app)
            app.activate();
        Main.panel.closeQuickSettings();
    }

    destroy() {
        Gio.bus_unwatch_name(this._watch);
        Gio.DBus.session.signal_unsubscribe(this._changed);
        super.destroy();
    }
});

const ProxyIndicator = GObject.registerClass(
class ProxyIndicator extends SystemIndicator {
    _init(icon) {
        super._init();
        this._icon = this._addIndicator();
        this._icon.gicon = icon;
        this._icon.visible = false;
        const toggle = new ProxyToggle(icon);
        toggle.connect('proxy-changed', (_t, on) => {
            this._icon.visible = on;
        });
        this.quickSettingsItems.push(toggle);
    }

    destroy() {
        this.quickSettingsItems.forEach(item => item.destroy());
        super.destroy();
    }
});

export default class HelloShardExtension extends Extension {
    enable() {
        const icon = Gio.icon_new_for_string(
            this.dir.get_child('icons').get_child('helloshard-symbolic.svg').get_path());
        this._indicator = new ProxyIndicator(icon);
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
    }

    disable() {
        this._indicator.destroy();
        this._indicator = null;
    }
}

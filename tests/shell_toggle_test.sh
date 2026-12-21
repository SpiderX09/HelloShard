#!/bin/bash
# The Quick Settings toggle, in a hidden GNOME Shell, with HelloShard as the
# deb installs it. Clicks the toggle the way a user would and checks what
# happens to the proxy. Needs gnome-shell, the installed package and a D-Bus
# session of its own:
#
#     dbus-run-session -- bash tests/shell_toggle_test.sh
#
# It uses temporary folders and its own settings store, so it never touches
# the desktop it runs on. HELLOSHARD_TEST_LANGUAGE picks en, de or ru.
set -euo pipefail

UUID=helloshard@spiderx09.github.io
APP=io.github.SpiderX09.HelloShard
LANGUAGE=${HELLOSHARD_TEST_LANGUAGE:-en}
case $LANGUAGE in
    en) ON="Proxy is on"; OFF="Proxy is off"; OPEN="Open HelloShard"; STARTING="Starting…"; STOPPING="Stopping…" ;;
    de) ON="Proxy ist an"; OFF="Proxy ist aus"; OPEN="HelloShard öffnen"; STARTING="Wird gestartet …"; STOPPING="Wird gestoppt …" ;;
    ru) ON="Прокси включён"; OFF="Прокси выключен"; OPEN="Открыть HelloShard"; STARTING="Запуск…"; STOPPING="Остановка…" ;;
    *) echo "no expected texts for $LANGUAGE" >&2; exit 2 ;;
esac

T=$(mktemp -d)
SHELL_PID=
cleanup() {
    if [ -n "$SHELL_PID" ]; then
        kill "$SHELL_PID" 2>/dev/null || true
        wait "$SHELL_PID" 2>/dev/null || true
    fi
    rm -rf "$T"
}
trap cleanup EXIT

# GNOME Shell's gettext ignores LANGUAGE under the C locale, so use a real one.
LANG=$(locale -a | grep -iE '^[a-z]{2}_[A-Z]{2}\.utf-?8$' | head -1)
[ -n "$LANG" ] || { echo "needs a UTF-8 locale such as en_US.UTF-8 (locale-gen)" >&2; exit 2; }
# Override inherited LC_ALL or LC_MESSAGES, which otherwise take precedence.
export LC_ALL="$LANG"
export XDG_RUNTIME_DIR=$T/run XDG_CONFIG_HOME=$T/config XDG_DATA_HOME=$T/data \
    XDG_CACHE_HOME=$T/cache XDG_STATE_HOME=$T/state GSETTINGS_BACKEND=keyfile \
    XDG_CURRENT_DESKTOP=GNOME XDG_SESSION_TYPE=wayland LANGUAGE LANG
unset DISPLAY WAYLAND_DISPLAY
mkdir -p "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME/sniper" "$XDG_DATA_HOME" "$XDG_CACHE_HOME" \
    "$XDG_STATE_HOME"
chmod 700 "$XDG_RUNTIME_DIR"

PORT=$(python3 -c 'import socket; s = socket.create_server(("127.0.0.1", 0)); print(s.getsockname()[1])')
cat > "$XDG_CONFIG_HOME/sniper/settings.json" <<EOF
{"check_updates": false, "dns_fallback": false, "fragment": 2, "method": 4, "no_doh": false,
 "port": $PORT, "skip_local": true, "verbose": false, "welcomed": true}
EOF
# HELLOSHARD_TEST_EXTENSION tests an extension folder, such as one from a
# deb built but not installed, in place of the installed one.
if [ -n "${HELLOSHARD_TEST_EXTENSION:-}" ]; then
    mkdir -p "$XDG_DATA_HOME/gnome-shell/extensions"
    cp -r "$HELLOSHARD_TEST_EXTENSION" "$XDG_DATA_HOME/gnome-shell/extensions/$UUID"
fi
gsettings set org.gnome.shell enabled-extensions "['$UUID']"

# The toggle starts "helloshard" from PATH. This one is the installed
# HelloShard, which also copies its activity log to a file, for failures.
mkdir -p "$T/bin"
cat > "$T/bin/helloshard" <<END_OF_LAUNCHER
#!/usr/bin/python3
import os
import sys
import time
sys.path.insert(0, os.environ.get("HELLOSHARD_TEST_SRC") or "/usr/lib/helloshard-linux/src")
import helloshard.ui as ui
from helloshard import app

# Hold each background operation until Shell has seen the transition.
# The application and its D-Bus main loop continue running normally.
def gated(operation, marker):
    def run(*args, **kwargs):
        deadline = time.monotonic() + 20
        while os.path.exists(marker) and time.monotonic() < deadline:
            time.sleep(0.05)
        return operation(*args, **kwargs)
    return run

ui.ProxyServer.start = gated(ui.ProxyServer.start, "$T/starting")
ui.ProxyServer.stop = gated(ui.ProxyServer.stop, "$T/stopping")

add = ui.Window._add_entries
def copy(self, entries):
    with open("$T/activity.log", "a") as log:
        log.writelines(f"{level} {text}\n" for level, text, _count in entries)
    add(self, entries)
ui.Window._add_entries = copy
sys.exit(app.main())
END_OF_LAUNCHER
chmod +x "$T/bin/helloshard"
export PATH=$T/bin:$PATH

gnome-shell --version
gnome-shell --headless --no-x11 --wayland-display=helloshard-test \
    --virtual-monitor 1280x800 --unsafe-mode > "$T/shell.log" 2>&1 &
SHELL_PID=$!

fail() {
    echo "FAILED: $*" >&2
    echo "--- HelloShard:" >&2
    gdbus call --session --dest $APP --object-path /io/github/SpiderX09/HelloShard \
        --method org.gtk.Actions.Describe proxy >&2 || true
    ps -eo pid,etime,args | grep -E "[h]elloshard" >&2 || true
    gsettings list-recursively org.gnome.system.proxy | grep -E "mode|http\.|https\." >&2 || true
    echo "--- HelloShard's activity:" >&2
    cat "$T/activity.log" >&2 2> /dev/null || true
    echo "--- GNOME Shell's log:" >&2
    tail -60 "$T/shell.log" >&2 || true
    exit 1
}

# JavaScript run inside GNOME Shell; prints what it returns, or fails.
# A string is printed as it is, anything else as JSON.
shell_js() {
    local reply
    reply=$(gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell \
        --method org.gnome.Shell.Eval "$1" 2>&1) || return 1
    case $reply in
        "(true, "*) python3 -c '
import ast, json, sys
value = json.loads(ast.literal_eval(sys.argv[1][7:-1]) or "null")   # Eval returns JSON
print(value if isinstance(value, str) else json.dumps(value))' "$reply" ;;
        *) echo "$reply" >&2; return 1 ;;
    esac
}

js_true() { [ "$(shell_js "$1")" = true ]; }

until_true() {   # description, seconds, command...
    local what=$1 seconds=$2
    shift 2
    for _ in $(seq $((seconds * 4))); do
        if "$@" > /dev/null 2>&1; then
            return 0
        fi
        sleep 0.25
    done
    fail "timed out: $what"
}

TOGGLE="Main.panel.statusArea.quickSettings.menu._grid.get_children().find(c => c.title === 'HelloShard')"
toggle() { shell_js "const t = $TOGGLE; $1"; }
shows() { [ "$(toggle "String([t.checked, t.subtitle])")" = "$1" ]; }
mode_is() { [ "$(gsettings get org.gnome.system.proxy mode)" = "'$1'" ]; }
running() {
    gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
        --method org.freedesktop.DBus.NameHasOwner $APP | grep -q true
}
stopped() { ! running; }
click() { toggle "t.emit('clicked', 1); 'clicked'" > /dev/null; }

until_true "GNOME Shell starting" 60 js_true "Main.layoutManager._startingUp === false"
# Extensions start a moment after the shell does; 1 is ACTIVE.
EXTENSION="Main.extensionManager.lookup('$UUID')"
active() { [ "$(shell_js "String($EXTENSION?.state)")" = 1 ]; }
if ! (until_true "" 30 active) 2> /dev/null; then
    fail "the extension did not start: $(shell_js "JSON.stringify({state: $EXTENSION?.state, error: String($EXTENSION?.error)})")"
fi
echo "the extension is active, from $(shell_js "$EXTENSION.path")"
until_true "the toggle appearing" 10 js_true "$TOGGLE !== undefined"

shows "false,$OFF" || fail "before: $(toggle "String([t.checked, t.subtitle])")"
mode_is none && ! running || fail "HelloShard must not run yet"
[ "$(toggle "t.menu._getMenuItems().map(i => i.label?.text).join('|')")" = "$OPEN" ] \
    || fail "the menu has no '$OPEN'"
echo "off, with HelloShard not running"

# Simulate a stale on indication just after the owner left the bus.
toggle "t._show(true); 'stale'" >/dev/null
click
until_true "stale off request clearing the toggle" 10 shows "false,$OFF"
stopped || fail "an off request started HelloShard"

touch "$T/starting"
click
until_true "HelloShard starting from the toggle" 30 running
until_true "starting subtitle" 10 shows "false,$STARTING"
click
mode_is none || fail "the proxy changed before start completed"
rm "$T/starting"
until_true "the proxy turning on" 30 mode_is manual
until_true "the toggle showing on" 10 shows "true,$ON"
[ "$(shell_js "String(Main.panel.statusArea.quickSettings._indicators.get_children().some(i => i.visible && i.get_children().some(c => c.visible && c.gicon?.get_file?.()?.get_path().includes('$UUID'))))")" = true ] \
    || fail "no HelloShard icon in the top bar"
echo "a click started HelloShard in the background, with the proxy on"

touch "$T/stopping"
click
until_true "stopping subtitle" 10 shows "true,$STOPPING"
click
mode_is manual || fail "the proxy changed before stop completed"
rm "$T/stopping"
until_true "the proxy turning off" 30 mode_is none
until_true "HelloShard quitting, with no window open" 30 stopped
until_true "the toggle showing off" 10 shows "false,$OFF"
echo "a second click turned the proxy off and HelloShard quit"

toggle "t.menu._getMenuItems()[0].activate(null); 'opened'" > /dev/null
until_true "Open HelloShard opening the window" 30 \
    js_true "global.display.list_all_windows().some(w => w.get_wm_class() === '$APP')"
mode_is none || fail "opening the window must not turn the proxy on"
echo "Open HelloShard opened the window, with the proxy still off"

# Straight away: the toggle may not have seen HelloShard start yet.
click
until_true "the proxy turning on from the toggle" 30 mode_is manual
until_true "the window finishing startup" 10 shows "true,$ON"
click
until_true "the proxy turning off from the toggle" 30 mode_is none
# Mode is restored first. Wait for the remaining settings too, before
# Shell writes extension preferences to the same isolated settings file.
until_true "complete proxy restoration" 30 test ! -e "$XDG_STATE_HOME/sniper/proxy-restore.json"
until_true "the visible window’s toggle showing off" 10 shows "false,$OFF"
running || fail "HelloShard must keep running while its window is open"
echo "with the window open, the toggle turns the proxy on and off"

shell_js "Main.extensionManager.disableExtension('$UUID'); 'disabled'" > /dev/null
until_true "the toggle going away" 10 \
    js_true "$TOGGLE === undefined"
# HelloShard ignores Quit while it is still turning the proxy off; a user
# would press it again, and so does this.
quit_app() {
    gdbus call --session --dest $APP --object-path /io/github/SpiderX09/HelloShard \
        --method org.gtk.Actions.Activate quit '[]' '{}' > /dev/null 2>&1 || true
    sleep 1
    stopped
}
until_true "HelloShard quitting" 30 quit_app
if grep -q "JS ERROR" "$T/shell.log"; then
    fail "GNOME Shell logged JavaScript errors"
fi
echo "Quick Settings toggle test passed ($LANGUAGE)"

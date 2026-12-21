#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
DEST_DIR="${1:-$PROJECT_DIR/dist}"
CONTROL_FILE="$PROJECT_DIR/packaging/debian/control"
VERSION="$(sed -n 's/^Version: //p' "$CONTROL_FILE")"
PACKAGE="helloshard-linux_${VERSION}_all.deb"

if ! command -v dpkg-deb >/dev/null 2>&1; then
    printf 'dpkg-deb is required to build this package.\n' >&2
    exit 1
fi

mkdir -p "$DEST_DIR" "$PROJECT_DIR/work"
BUILD_ROOT="$(mktemp -d "$PROJECT_DIR/work/deb-build.XXXXXX")"
cleanup() {
    python3 - "$BUILD_ROOT" <<'PY'
import shutil
import sys
from pathlib import Path
shutil.rmtree(Path(sys.argv[1]), ignore_errors=True)
PY
}
trap cleanup EXIT

ROOT="$BUILD_ROOT/root"
mkdir -p "$ROOT/DEBIAN" \
         "$ROOT/usr/lib/helloshard-linux" \
         "$ROOT/usr/lib/helloshard-linux/packaging" \
         "$ROOT/usr/bin" \
         "$ROOT/usr/share/applications" \
         "$ROOT/etc/xdg/autostart" \
         "$ROOT/etc/apt/sources.list.d" \
         "$ROOT/usr/share/keyrings" \
         "$ROOT/usr/share/icons/hicolor/256x256/apps" \
         "$ROOT/usr/share/icons/hicolor/scalable/apps"
install -m 0644 "$CONTROL_FILE" "$ROOT/DEBIAN/control"
python3 - "$PROJECT_DIR/src" "$ROOT/usr/lib/helloshard-linux/src" <<'PY'
import shutil
import sys
from pathlib import Path

shutil.copytree(
    Path(sys.argv[1]), Path(sys.argv[2]),
    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
)
PY
install -m 0644 "$PROJECT_DIR/LICENSE" "$ROOT/usr/lib/helloshard-linux/LICENSE"
install -m 0644 "$PROJECT_DIR/docs/guide.md" "$ROOT/usr/lib/helloshard-linux/guide.md"
install -m 0644 "$PROJECT_DIR/packaging/helloshard.png" \
    "$ROOT/usr/lib/helloshard-linux/packaging/helloshard.png"
install -m 0644 "$PROJECT_DIR/packaging/helloshard.svg" \
    "$ROOT/usr/lib/helloshard-linux/packaging/helloshard.svg"
install -m 0644 "$PROJECT_DIR/packaging/helloshard.png" \
    "$ROOT/usr/share/icons/hicolor/256x256/apps/helloshard.png"
install -m 0644 "$PROJECT_DIR/packaging/helloshard.svg" \
    "$ROOT/usr/share/icons/hicolor/scalable/apps/helloshard.svg"

cat > "$ROOT/usr/bin/helloshard" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /usr/lib/helloshard-linux/src/run_helloshard.py "$@"
EOF
chmod 0755 "$ROOT/usr/bin/helloshard"

# The same entry as the Flatpak's, which only swaps in an icon named after the app.
install -m 0644 "$PROJECT_DIR/packaging/io.github.SpiderX09.HelloShard.desktop" \
    "$ROOT/usr/share/applications/io.github.SpiderX09.HelloShard.desktop"
install -D -m 0644 "$PROJECT_DIR/packaging/io.github.SpiderX09.HelloShard.metainfo.xml" \
    "$ROOT/usr/share/metainfo/io.github.SpiderX09.HelloShard.metainfo.xml"

# GNOME's Quick Settings toggle. Installed for everyone but off until each
# user turns it on in the Extensions app; see the guide.
EXTENSION="$ROOT/usr/share/gnome-shell/extensions/helloshard@spiderx09.github.io"
mkdir -p "$EXTENSION"
cp -r "$PROJECT_DIR/packaging/shell-extension/helloshard@spiderx09.github.io/." "$EXTENSION/"
PYTHONPATH="$PROJECT_DIR/src" python3 -m helloshard.shellext locale "$EXTENSION/locale"

# At login, undo proxy settings left behind by a crash or power loss. Without
# this the user would be offline until they happened to open HelloShard.
cat > "$ROOT/etc/xdg/autostart/io.github.SpiderX09.HelloShard.Recover.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=HelloShard proxy recovery
Comment=Restore proxy settings after an interrupted session
Comment[de]=Proxy-Einstellungen nach einer unterbrochenen Sitzung wiederherstellen
Comment[ru]=Восстановить настройки прокси после прерванного сеанса
Exec=/usr/bin/helloshard --recover
TryExec=/usr/bin/helloshard
OnlyShowIn=GNOME;
NoDisplay=true
Terminal=false
EOF
# Updates: the package adds HelloShard's apt repository and the key it is
# signed with. The sources file is a conffile, so a user who deletes it to
# stop updates keeps it deleted across upgrades.
install -m 0644 "$PROJECT_DIR/packaging/apt/helloshard.sources" \
    "$ROOT/etc/apt/sources.list.d/helloshard.sources"
install -m 0644 "$PROJECT_DIR/packaging/apt/helloshard-archive-keyring.asc" \
    "$ROOT/usr/share/keyrings/helloshard-archive-keyring.asc"

printf '%s\n' /etc/xdg/autostart/io.github.SpiderX09.HelloShard.Recover.desktop \
    /etc/apt/sources.list.d/helloshard.sources > "$ROOT/DEBIAN/conffiles"

find "$ROOT" -type d -exec chmod 0755 {} +
find "$ROOT" -type f -exec chmod 0644 {} +
chmod 0755 "$ROOT/usr/bin/helloshard"

install -m 0755 "$PROJECT_DIR/packaging/debian/postinst" "$PROJECT_DIR/packaging/debian/postrm" "$ROOT/DEBIAN/"

dpkg-deb --build --root-owner-group "$ROOT" "$BUILD_ROOT/$PACKAGE"
install -m 0644 "$BUILD_ROOT/$PACKAGE" "$DEST_DIR/$PACKAGE"
printf 'Built %s\n' "$DEST_DIR/$PACKAGE"

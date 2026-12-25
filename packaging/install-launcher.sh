#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ICON_SOURCE="$PROJECT_DIR/packaging/helloshard.png"
SVG_ICON_SOURCE="$PROJECT_DIR/packaging/helloshard.svg"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP_DIR="$DATA_HOME/applications"
ICON_DIR="$DATA_HOME/icons/hicolor/256x256/apps"
SCALABLE_ICON_DIR="$DATA_HOME/icons/hicolor/scalable/apps"
DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
APP_LAUNCHER="$APP_DIR/io.github.SpiderX09.HelloShard.desktop"

# Remove stale per-user launcher files from the previous app branding.
python3 - "$APP_DIR/helloshard.desktop" "$APP_DIR/sniper.desktop" "$APP_DIR/sniper-linux.desktop" \
    "$DATA_HOME/icons/hicolor/256x256/apps/sniper.png" \
    "${DESKTOP_DIR:+$DESKTOP_DIR/SNIper.desktop}" <<'PY'
import sys
from pathlib import Path

for name in sys.argv[1:]:
    if name:
        Path(name).unlink(missing_ok=True)
PY

mkdir -p "$APP_DIR" "$ICON_DIR" "$SCALABLE_ICON_DIR"
install -m 0644 "$ICON_SOURCE" "$ICON_DIR/helloshard.png"
install -m 0644 "$SVG_ICON_SOURCE" "$SCALABLE_ICON_DIR/helloshard.svg"

cat > "$APP_LAUNCHER" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=HelloShard
Comment=Open sites that your network blocks by name
Exec=python3 "$PROJECT_DIR/src/run_helloshard.py"
Path=$PROJECT_DIR
TryExec=python3
Icon=helloshard
Terminal=false
Categories=Network;
StartupNotify=true
EOF
chmod 0755 "$APP_LAUNCHER"

if [[ -n "$DESKTOP_DIR" && -d "$DESKTOP_DIR" ]]; then
    DESKTOP_LAUNCHER="$DESKTOP_DIR/HelloShard.desktop"
    install -m 0755 "$APP_LAUNCHER" "$DESKTOP_LAUNCHER"
    if command -v gio >/dev/null 2>&1; then
        gio set "$DESKTOP_LAUNCHER" metadata::trusted true || true
    fi
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi

printf 'Installed HelloShard in the Applications menu.\n'
if [[ -n "$DESKTOP_DIR" && -d "$DESKTOP_DIR" ]]; then
    printf 'Added a desktop icon at %s/HelloShard.desktop\n' "$DESKTOP_DIR"
fi

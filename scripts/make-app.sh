#!/usr/bin/env bash
# Build Vigil.app (a native window around `vigil ui`) and install it to ~/Applications.
# The bundle executable is the release `vigil` binary itself: started with no arguments from
# inside an .app it runs `vigil app` (see parse_cli in scanner/src/main.rs).
set -euo pipefail

[ "$(uname -s)" = Darwin ] || { echo "make-app.sh: macOS only" >&2; exit 1; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# VIGIL_APP_DEST installs somewhere else (for example a scratch folder) without touching a running Vigil.
DEST="${VIGIL_APP_DEST:-$HOME/Applications/Vigil.app}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cargo build --release --manifest-path "$ROOT/scanner/Cargo.toml"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/scanner/Cargo.toml" | head -n1)"

APP="$WORK/Vigil.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$ROOT/scanner/target/release/vigil" "$APP/Contents/MacOS/Vigil"

# Icon: assets/icon-1024.png -> iconset (sips) -> Vigil.icns (iconutil).
ICON_KEY=""
ICON_SRC="$ROOT/assets/icon-1024.png"
if [ -f "$ICON_SRC" ]; then
  SET="$WORK/Vigil.iconset"
  mkdir "$SET"
  for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$ICON_SRC" --out "$SET/icon_${sz}x${sz}.png" >/dev/null
    sips -z "$((sz * 2))" "$((sz * 2))" "$ICON_SRC" --out "$SET/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "$SET" -o "$APP/Contents/Resources/Vigil.icns"
  ICON_KEY="  <key>CFBundleIconFile</key><string>Vigil</string>"
else
  echo "make-app.sh: $ICON_SRC not found; building without an icon" >&2
fi

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Vigil</string>
  <key>CFBundleDisplayName</key><string>Vigil</string>
  <key>CFBundleIdentifier</key><string>dev.vigil.app</string>
  <key>CFBundleExecutable</key><string>Vigil</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
${ICON_KEY}
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
PLIST
plutil -lint "$APP/Contents/Info.plist" >/dev/null

# Replace any installed copy (stop a running one first so the new build is what launches).
if [ -z "${VIGIL_APP_DEST:-}" ]; then
  pkill -x Vigil 2>/dev/null || true
fi
mkdir -p "$(dirname "$DEST")"
rm -rf "$DEST"
ditto "$APP" "$DEST"
codesign --force --deep -s - "$DEST"
codesign --verify --deep --strict "$DEST"

echo "Installed $DEST"
echo "Open it with: open \"$DEST\""

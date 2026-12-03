#!/usr/bin/env bash
# Build Vigil.app (a native window around `vigil ui`) and install it to ~/Applications.
# The bundle executable is the release `vigil` binary itself: started with no arguments from
# inside an .app it runs `vigil app` (see parse_cli in scanner/src/main.rs).
set -euo pipefail

[ "$(uname -s)" = Darwin ] || { echo "make-app.sh: macOS only" >&2; exit 1; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$HOME/Applications/Vigil.app"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cargo build --release --manifest-path "$ROOT/scanner/Cargo.toml"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/scanner/Cargo.toml" | head -n1)"

APP="$WORK/Vigil.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$ROOT/scanner/target/release/vigil" "$APP/Contents/MacOS/Vigil"

# Icon: a plain shield on a blue tile, drawn with CoreGraphics. Skipped if swift is missing.
ICON_KEY=""
if command -v swift >/dev/null 2>&1; then
  cat > "$WORK/icon.swift" <<'SWIFT'
import AppKit

let out = CommandLine.arguments[1]
let s = 1024
let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: s, pixelsHigh: s, bitsPerSample: 8, samplesPerPixel: 4,
    hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

// macOS icon grid: an 824pt rounded tile centred on the 1024pt canvas.
let tile = NSBezierPath(
    roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
NSGradient(
    starting: NSColor(srgbRed: 0.25, green: 0.61, blue: 1.0, alpha: 1),
    ending: NSColor(srgbRed: 0.0, green: 0.40, blue: 0.86, alpha: 1))!.draw(in: tile, angle: -90)

// Shield in a unit box, scaled to 440 x 500 and centred.
func pt(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
    NSPoint(x: 512 - 220 + x * 440, y: 512 - 250 + y * 500)
}
let shield = NSBezierPath()
shield.move(to: pt(0.5, 1.0))
shield.curve(to: pt(0.96, 0.86), controlPoint1: pt(0.65, 0.90), controlPoint2: pt(0.82, 0.86))
shield.line(to: pt(0.96, 0.50))
shield.curve(to: pt(0.5, 0.0), controlPoint1: pt(0.96, 0.25), controlPoint2: pt(0.75, 0.08))
shield.curve(to: pt(0.04, 0.50), controlPoint1: pt(0.25, 0.08), controlPoint2: pt(0.04, 0.25))
shield.line(to: pt(0.04, 0.86))
shield.curve(to: pt(0.5, 1.0), controlPoint1: pt(0.18, 0.86), controlPoint2: pt(0.35, 0.90))
shield.close()

NSGraphicsContext.saveGraphicsState()
let shadow = NSShadow()
shadow.shadowColor = NSColor(white: 0, alpha: 0.28)
shadow.shadowBlurRadius = 28
shadow.shadowOffset = NSSize(width: 0, height: -12)
shadow.set()
NSColor.white.setFill()
shield.fill()
NSGraphicsContext.restoreGraphicsState()

let check = NSBezierPath()
check.move(to: pt(0.30, 0.50))
check.line(to: pt(0.45, 0.35))
check.line(to: pt(0.72, 0.66))
check.lineWidth = 46
check.lineCapStyle = .round
check.lineJoinStyle = .round
NSColor(srgbRed: 0.0, green: 0.40, blue: 0.86, alpha: 1).setStroke()
check.stroke()

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))
SWIFT
  if swift "$WORK/icon.swift" "$WORK/icon.png" 2>"$WORK/icon.log"; then
    SET="$WORK/Vigil.iconset"
    mkdir "$SET"
    for sz in 16 32 128 256 512; do
      sips -z "$sz" "$sz" "$WORK/icon.png" --out "$SET/icon_${sz}x${sz}.png" >/dev/null
      sips -z "$((sz * 2))" "$((sz * 2))" "$WORK/icon.png" --out "$SET/icon_${sz}x${sz}@2x.png" >/dev/null
    done
    iconutil -c icns "$SET" -o "$APP/Contents/Resources/Vigil.icns"
    ICON_KEY="  <key>CFBundleIconFile</key><string>Vigil</string>"
  else
    echo "make-app.sh: icon skipped ($(tail -n1 "$WORK/icon.log"))" >&2
  fi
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
pkill -x Vigil 2>/dev/null || true
mkdir -p "$HOME/Applications"
rm -rf "$DEST"
ditto "$APP" "$DEST"
codesign --force --deep -s - "$DEST"
codesign --verify --deep --strict "$DEST"

echo "Installed $DEST"
echo "Open it with: open \"$DEST\""

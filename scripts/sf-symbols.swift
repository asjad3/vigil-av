#!/usr/bin/env swift
// Exports the SF Symbols used by the Vigil UI as 2x template PNGs.
//
//   swift scripts/sf-symbols.swift [output-dir]
//
// Output: scanner/ui/assets/sym/<symbol.name>.png, 40x40 px (20 pt @2x), black on transparent.
// The UI paints them with CSS `mask-image` + `background-color: currentColor`, so they follow
// the text colour in light and dark mode. Run this on a Mac whenever the list below changes and
// commit the PNGs; the app itself never needs Swift at build time.

import AppKit

let symbols: [String] = [
    // Sidebar
    "shield.lefthalf.filled",
    "magnifyingglass",
    "archivebox",
    "clock.arrow.circlepath",
    "antenna.radiowaves.left.and.right",
    "sparkles",
    "gearshape",
    // Status and findings
    "checkmark.circle.fill",
    "exclamationmark.triangle.fill",
    "xmark.octagon.fill",
    "checkmark",
    "minus.circle",
    "stop.circle",
    // Objects
    "folder",
    "doc",
    "shippingbox",
    "globe",
    "bolt.shield",
    // Actions
    "chevron.right",
    "chevron.left",
    "arrow.clockwise",
    "trash",
    "arrow.uturn.backward",
    "eye",
    "plus",
    "minus",
    "stop.fill",
    "xmark.circle.fill",
    "arrow.up.circle.fill",
]

let canvas = 40            // px, = 20 pt @2x
let pointSize: CGFloat = 17 * 2  // symbol is rendered at 17 pt @2x, regular weight

let outDir: String = {
    if CommandLine.arguments.count > 1 { return CommandLine.arguments[1] }
    let script = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
    let root = script.deletingLastPathComponent().deletingLastPathComponent()
    return root.appendingPathComponent("scanner/ui/assets/sym").path
}()

try FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

let config = NSImage.SymbolConfiguration(pointSize: pointSize, weight: .regular, scale: .medium)
var failed = 0

for name in symbols {
    guard let base = NSImage(systemSymbolName: name, accessibilityDescription: nil),
          let image = base.withSymbolConfiguration(config) else {
        FileHandle.standardError.write(Data("missing symbol: \(name)\n".utf8))
        failed += 1
        continue
    }
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: canvas, pixelsHigh: canvas,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { continue }
    rep.size = NSSize(width: canvas, height: canvas)

    NSGraphicsContext.saveGraphicsState()
    guard let ctx = NSGraphicsContext(bitmapImageRep: rep) else { continue }
    NSGraphicsContext.current = ctx
    ctx.imageInterpolation = .high

    // Fit inside the canvas (never upscale), centred.
    let src = image.size
    let scale = min(1, CGFloat(canvas) / max(src.width, 1), CGFloat(canvas) / max(src.height, 1))
    let w = src.width * scale, h = src.height * scale
    let rect = NSRect(x: (CGFloat(canvas) - w) / 2, y: (CGFloat(canvas) - h) / 2, width: w, height: h)
    image.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1)

    // Force pure black, keeping the alpha channel (template image).
    NSColor.black.setFill()
    NSRect(x: 0, y: 0, width: canvas, height: canvas).fill(using: .sourceAtop)
    NSGraphicsContext.restoreGraphicsState()

    guard let png = rep.representation(using: .png, properties: [:]) else { continue }
    try png.write(to: URL(fileURLWithPath: outDir).appendingPathComponent("\(name).png"))
}

print("wrote \(symbols.count - failed) symbols to \(outDir)")
if failed > 0 { exit(1) }

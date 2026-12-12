import AppKit
import Foundation

guard CommandLine.arguments.count == 3,
      let chromeIcon = NSImage(contentsOfFile: CommandLine.arguments[1]) else {
    fputs("usage: render-chrome-de-icon.swift CHROME_ICNS OUTPUT_ICONSET\n", stderr)
    exit(1)
}

let iconset = CommandLine.arguments[2]
try FileManager.default.createDirectory(atPath: iconset, withIntermediateDirectories: true)

let variants: [(String, Int)] = [
    ("icon_16x16.png", 16), ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32), ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128), ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256), ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512), ("icon_512x512@2x.png", 1024),
]

for (name, pixels) in variants {
    guard let bitmap = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
        isPlanar: false, colorSpaceName: .deviceRGB,
        bytesPerRow: 0, bitsPerPixel: 0
    ), let graphics = NSGraphicsContext(bitmapImageRep: bitmap) else {
        fatalError("Cannot create \(pixels)-pixel icon")
    }

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = graphics
    graphics.imageInterpolation = .high

    let side = CGFloat(pixels)
    chromeIcon.draw(in: NSRect(x: 0, y: 0, width: side, height: side))

    let badge = NSRect(x: side * 0.48, y: side * 0.04,
                       width: side * 0.48, height: side * 0.34)
    NSColor.white.setFill()
    NSBezierPath(roundedRect: badge, xRadius: side * 0.065,
                 yRadius: side * 0.065).fill()

    let flag = badge.insetBy(dx: max(1, side * 0.018),
                             dy: max(1, side * 0.018))
    NSGraphicsContext.current?.saveGraphicsState()
    NSBezierPath(roundedRect: flag, xRadius: side * 0.045,
                 yRadius: side * 0.045).addClip()
    for (index, color) in [NSColor.systemYellow, NSColor.systemRed, NSColor.black].enumerated() {
        color.setFill()
        NSRect(x: flag.minX, y: flag.minY + CGFloat(index) * flag.height / 3,
               width: flag.width, height: flag.height / 3 + 1).fill()
    }
    NSGraphicsContext.current?.restoreGraphicsState()
    graphics.flushGraphics()
    NSGraphicsContext.restoreGraphicsState()

    guard let png = bitmap.representation(using: .png, properties: [:]) else {
        fatalError("Cannot encode \(pixels)-pixel icon")
    }
    try png.write(to: URL(fileURLWithPath: iconset).appendingPathComponent(name))
}

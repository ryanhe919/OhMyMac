// 验证 Swift 经由 UniFFI 调用真实 Rust 相似图片预分桶与 Apple Vision 特征聚类端到端混合流水线。

import CoreGraphics
import Darwin
import Foundation
import ImageIO
import Synchronization
import Testing
import UniformTypeIdentifiers

@testable import OhMyMacCore

extension CoreE2ETests {
  /// 验证真实 RustOhMyMacEngine 在隔离目录上完成 Rust 第一阶段感知哈希分桶与 Swift Apple Vision 第二阶段聚类闭环。
  @Test("UniFFI Similar Images E2E runs Rust perceptual bucketing plus Apple Vision clustering")
  func uniffiSimilarImagesHybridRoundTrip() async throws {
    let fm = FileManager.default
    let rawSandbox = fm.temporaryDirectory
      .appendingPathComponent("omm-e2e-similar-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: rawSandbox, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: rawSandbox) }

    let canonicalPath: String = rawSandbox.path.withCString { cPath in
      guard let resolved = Darwin.realpath(cPath, nil) else {
        return rawSandbox.path
      }
      defer { free(resolved) }
      return String(cString: resolved)
    }
    let sandboxURL = URL(fileURLWithPath: canonicalPath, isDirectory: true)

    let sharpURL = sandboxURL.appendingPathComponent("harbor_sharp.png")
    let blurredURL = sandboxURL.appendingPathComponent("harbor_soft.jpg")
    let distinctURL = sandboxURL.appendingPathComponent("grid_distinct.png")

    let sharpImg = try Self.makeHybridSceneCGImage(width: 240, height: 180, blurRadius: 0)
    let softImg = try Self.makeHybridSceneCGImage(width: 240, height: 180, blurRadius: 4)
    let distinctImg = try Self.makeHybridDistinctCGImage(width: 240, height: 180)

    try Self.writeHybridImage(sharpImg, to: sharpURL, type: .png)
    try Self.writeHybridImage(softImg, to: blurredURL, type: .jpeg)
    try Self.writeHybridImage(distinctImg, to: distinctURL, type: .png)

    let engine = try RustOhMyMacEngine(inMemory: true)
    let progressBox = Mutex<[ScanProgressEvent]>([])

    let report = try await engine.scanSimilarImages(
      scanRoots: [sandboxURL.path],
      sensitivity: .balanced,
      operationID: "swift-e2e-similar-images"
    ) { event in
      progressBox.withLock { $0.append(event) }
    }

    let events = progressBox.withLock { $0 }
    #expect(!events.isEmpty)
    #expect(report.totalImagesScanned == 3)
    #expect(report.groups.count == 1)

    let group = try #require(report.groups.first)
    #expect(group.photos.count == 2)
    #expect(group.photos.allSatisfy { $0.fileName != "grid_distinct.png" })

    let primaries = group.photos.filter(\.isGroupPrimary)
    #expect(primaries.count == 1)
    #expect(primaries[0].fileName == "harbor_sharp.png")
    #expect(group.primaryPhotoID == primaries[0].id)
    #expect(group.reclaimableBytes > 0)
  }

  /// 生成具备清晰海岸天际线与建筑窗口高频边缘的合成场景位图并支持可选模糊退化。
  private static func makeHybridSceneCGImage(
    width: Int,
    height: Int,
    blurRadius: Int
  ) throws -> CGImage {
    var rgba = [UInt8](repeating: 0, count: width * height * 4)
    for y in 0..<height {
      let fy = Double(y) / Double(height)
      for x in 0..<width {
        let fx = Double(x) / Double(width)
        var r = 64.0 + (1.0 - fy) * 145.0
        var g = 105.0 + (1.0 - fy) * 95.0
        var b = 175.0 + fx * 55.0
        if fy > 0.50 {
          let tower = (fx > 0.16 && fx < 0.45) || (fx > 0.56 && fx < 0.85)
          if tower {
            let win = (x % 10 < 5 && y % 12 < 6)
            r = win ? 235.0 : 30.0
            g = win ? 215.0 : 34.0
            b = win ? 175.0 : 42.0
          } else {
            r = 42.0
            g = 68.0
            b = 98.0
          }
        }
        let off = (y * width + x) * 4
        rgba[off] = UInt8(clamping: Int(r))
        rgba[off + 1] = UInt8(clamping: Int(g))
        rgba[off + 2] = UInt8(clamping: Int(b))
        rgba[off + 3] = 255
      }
    }
    if blurRadius > 0 {
      rgba = Self.hybridBoxBlur(rgba, width: width, height: height, radius: blurRadius)
    }
    return try Self.makeHybridCGImage(rgba: rgba, width: width, height: height)
  }

  /// 生成与风景完全不同的红绿高对比棋盘负样本位图。
  private static func makeHybridDistinctCGImage(width: Int, height: Int) throws -> CGImage {
    var rgba = [UInt8](repeating: 0, count: width * height * 4)
    for y in 0..<height {
      for x in 0..<width {
        let cell = ((x / 16) + (y / 16)) % 2 == 0
        let off = (y * width + x) * 4
        rgba[off] = cell ? 225 : 20
        rgba[off + 1] = cell ? 24 : 215
        rgba[off + 2] = cell ? 45 : 35
        rgba[off + 3] = 255
      }
    }
    return try Self.makeHybridCGImage(rgba: rgba, width: width, height: height)
  }

  /// 对 RGBA8 像素执行二维邻域盒式模糊以降低高频边缘锐度。
  private static func hybridBoxBlur(
    _ input: [UInt8],
    width: Int,
    height: Int,
    radius: Int
  ) -> [UInt8] {
    var out = input
    for y in 0..<height {
      for x in 0..<width {
        var rSum = 0
        var gSum = 0
        var bSum = 0
        var count = 0
        for ny in max(0, y - radius)...min(height - 1, y + radius) {
          for nx in max(0, x - radius)...min(width - 1, x + radius) {
            let off = (ny * width + nx) * 4
            rSum += Int(input[off])
            gSum += Int(input[off + 1])
            bSum += Int(input[off + 2])
            count += 1
          }
        }
        let dst = (y * width + x) * 4
        out[dst] = UInt8(rSum / max(1, count))
        out[dst + 1] = UInt8(gSum / max(1, count))
        out[dst + 2] = UInt8(bSum / max(1, count))
        out[dst + 3] = 255
      }
    }
    return out
  }

  /// 从 RGBA8 原始字节数组创建 CoreGraphics 图像对象。
  private static func makeHybridCGImage(rgba: [UInt8], width: Int, height: Int) throws -> CGImage {
    var mutable = rgba
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bitmapInfo =
      CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
    let created: CGImage? = mutable.withUnsafeMutableBytes { ptr in
      guard let base = ptr.baseAddress else { return nil }
      guard
        let ctx = CGContext(
          data: base,
          width: width,
          height: height,
          bitsPerComponent: 8,
          bytesPerRow: width * 4,
          space: colorSpace,
          bitmapInfo: bitmapInfo
        )
      else {
        return nil
      }
      return ctx.makeImage()
    }
    return try #require(created)
  }

  /// 将位图编码为指定图像格式（PNG 或 JPEG）并写入本地沙盒文件。
  private static func writeHybridImage(
    _ image: CGImage,
    to url: URL,
    type: UTType
  ) throws {
    let dest = try #require(
      CGImageDestinationCreateWithURL(url as CFURL, type.identifier as CFString, 1, nil)
    )
    CGImageDestinationAddImage(dest, image, nil)
    #expect(CGImageDestinationFinalize(dest))
  }
}

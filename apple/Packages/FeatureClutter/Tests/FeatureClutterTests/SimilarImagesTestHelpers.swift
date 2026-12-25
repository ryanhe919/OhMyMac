// 提供相似图片单元测试所需的合成 PNG 场景图像生成、模糊退化与确定性轮询等待辅助方法。

import CoreGraphics
import Foundation
import ImageIO
import OhMyMacCore
import Testing
import UniformTypeIdentifiers

extension SimilarImagesUnitTests {
  /// 使用单调时钟按固定轮询间隔等待条件成立，避免并发代码覆盖率高负载下的固定休眠抖动。
  func waitUntil(
    timeout: Duration = .seconds(5),
    pollInterval: Duration = .milliseconds(15),
    condition: @MainActor () -> Bool
  ) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: timeout)
    while !condition() {
      if clock.now >= deadline {
        return false
      }
      try? await Task.sleep(for: pollInterval)
    }
    return true
  }

  /// 创建独立临时图片目录用于存放真实合成 PNG 测试样本。
  func makeTemporaryImageDirectory() throws -> URL {
    let url = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-similar-unit-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
  }

  /// 构造包含丰富锐利建筑边缘与天空太阳几何细节的合成图像，支持亮度偏移、裁剪与盒式模糊。
  func makeDetailedSceneImage(
    width: Int,
    height: Int,
    brightnessOffset: Int,
    cropInset: Int,
    blurRadius: Int
  ) throws -> CGImage {
    let fullW = width + cropInset * 2
    let fullH = height + cropInset * 2
    var pixels = [UInt8](repeating: 0, count: width * height * 4)

    for y in 0..<height {
      let fy = Double(y + cropInset) / Double(fullH)
      for x in 0..<width {
        let fx = Double(x + cropInset) / Double(fullW)
        let skyR = 70.0 + (1.0 - fy) * 140.0
        let skyG = 110.0 + (1.0 - fy) * 95.0
        let skyB = 165.0 + fx * 65.0

        var r = skyR
        var g = skyG
        var b = skyB

        let dx = fx - 0.25
        let dy = fy - 0.24
        if dx * dx + dy * dy < 0.014 {
          r = 250
          g = 225
          b = 120
        }

        if fy > 0.56 {
          let stripe = ((x + cropInset) % 12 < 6) ? 1.0 : 0.0
          let windowRow = ((y + cropInset) % 14 < 7) ? 1.0 : 0.0
          let building =
            (fx > 0.12 && fx < 0.44 && fy > 0.42) || (fx > 0.54 && fx < 0.88 && fy > 0.48)
          if building {
            let lit = (stripe > 0.5 && windowRow > 0.5) ? 225.0 : 32.0
            r = lit
            g = lit * 0.92
            b = lit * 0.78
          } else {
            let wave = ((x + y) % 8 < 4) ? 58.0 : 28.0
            r = wave
            g = wave + 24.0
            b = wave + 52.0
          }
        }

        let offset = (y * width + x) * 4
        pixels[offset] = UInt8(clamping: Int(r.rounded()) + brightnessOffset)
        pixels[offset + 1] = UInt8(clamping: Int(g.rounded()) + brightnessOffset)
        pixels[offset + 2] = UInt8(clamping: Int(b.rounded()) + brightnessOffset)
        pixels[offset + 3] = 255
      }
    }

    if blurRadius > 0 {
      pixels = boxBlurRGBA(pixels, width: width, height: height, radius: blurRadius)
    }
    return try makeCGImage(rgba: pixels, width: width, height: height)
  }

  /// 构造高对比度红黑对角条纹图像作为与自然风景截然不同的负样本。
  func makeDistinctCheckerSceneImage(width: Int, height: Int) throws -> CGImage {
    var pixels = [UInt8](repeating: 0, count: width * height * 4)
    for y in 0..<height {
      for x in 0..<width {
        let diag = ((x / 18) + (y / 18)) % 2 == 0
        let offset = (y * width + x) * 4
        pixels[offset] = diag ? 220 : 18
        pixels[offset + 1] = diag ? 28 : 210
        pixels[offset + 2] = diag ? 42 : 30
        pixels[offset + 3] = 255
      }
    }
    return try makeCGImage(rgba: pixels, width: width, height: height)
  }

  /// 对 RGBA8 缓冲区执行两次可分离盒式模糊以模拟真实对焦偏移与运动模糊。
  func boxBlurRGBA(_ input: [UInt8], width: Int, height: Int, radius: Int) -> [UInt8] {
    let pass1 = boxBlurPass(input, width: width, height: height, radius: radius)
    return boxBlurPass(pass1, width: width, height: height, radius: radius)
  }

  /// 执行单轮二维邻域均值模糊以平滑高频边缘细节。
  func boxBlurPass(_ input: [UInt8], width: Int, height: Int, radius: Int) -> [UInt8] {
    var output = input
    for y in 0..<height {
      for x in 0..<width {
        var rSum = 0
        var gSum = 0
        var bSum = 0
        var count = 0
        let y0 = max(0, y - radius)
        let y1 = min(height - 1, y + radius)
        let x0 = max(0, x - radius)
        let x1 = min(width - 1, x + radius)
        for ny in y0...y1 {
          for nx in x0...x1 {
            let off = (ny * width + nx) * 4
            rSum += Int(input[off])
            gSum += Int(input[off + 1])
            bSum += Int(input[off + 2])
            count += 1
          }
        }
        let dst = (y * width + x) * 4
        output[dst] = UInt8(rSum / max(1, count))
        output[dst + 1] = UInt8(gSum / max(1, count))
        output[dst + 2] = UInt8(bSum / max(1, count))
        output[dst + 3] = 255
      }
    }
    return output
  }

  /// 从 RGBA8 字节数组创建 CoreGraphics 位图图像对象。
  func makeCGImage(rgba: [UInt8], width: Int, height: Int) throws -> CGImage {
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

  /// 将 CGImage 以标准 PNG 格式编码落盘。
  func writePNG(_ image: CGImage, to url: URL) throws {
    let dest = try #require(
      CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)
    )
    CGImageDestinationAddImage(dest, image, nil)
    #expect(CGImageDestinationFinalize(dest))
  }

  /// 按落盘文件真实字节大小构造供 Vision 聚类测试使用的候选照片记录。
  func makeCandidate(
    id: String,
    url: URL,
    width: UInt32,
    height: UInt32,
    exifScore: UInt32
  ) -> SimilarImageCandidate {
    let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
    let size = (attrs?[.size] as? NSNumber)?.uint64Value ?? 4_096
    return SimilarImageCandidate(
      id: id,
      path: url.path,
      fileName: url.lastPathComponent,
      sizeBytes: size,
      width: width,
      height: height,
      dhash: 0xAA00_BB00_CC00_DD00,
      phash: 0xAA00_BB00_CC00_DD00,
      capturedEpochSecs: 1_760_000_000,
      modifiedEpochSecs: 1_760_000_000,
      exifScore: exifScore,
      format: "PNG"
    )
  }
}

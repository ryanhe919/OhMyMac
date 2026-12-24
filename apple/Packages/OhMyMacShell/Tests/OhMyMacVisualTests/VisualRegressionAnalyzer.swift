// 离屏视觉回归位图指标分析、感知哈希比对与结构化报告序列化工具。

import CoreGraphics
import Foundation
import ImageIO

/// 视觉回归图像加载、光栅化与双图比对过程中抛出的结构化错误类型。
enum VisualRegressionAnalyzerError: Error, LocalizedError, Sendable {
  case imageSourceCreationFailed(String)
  case imageDecodeFailed(String)
  case invalidImageDimensions(width: Int, height: Int)
  case bitmapContextCreationFailed(width: Int, height: Int)
  case dimensionMismatch(lhsWidth: Int, lhsHeight: Int, rhsWidth: Int, rhsHeight: Int)

  var errorDescription: String? {
    switch self {
    case .imageSourceCreationFailed(let path):
      return "无法创建图像源: \(path)"
    case .imageDecodeFailed(let path):
      return "无法解码 PNG 图像: \(path)"
    case .invalidImageDimensions(let width, let height):
      return "图像尺寸无效: \(width)x\(height)"
    case .bitmapContextCreationFailed(let width, let height):
      return "无法分配位图上下文: \(width)x\(height)"
    case .dimensionMismatch(let lhsWidth, let lhsHeight, let rhsWidth, let rhsHeight):
      return "图像尺寸不一致: \(lhsWidth)x\(lhsHeight) vs \(rhsWidth)x\(rhsHeight)"
    }
  }
}

/// 单幅离屏渲染 PNG 图像的像素尺寸、亮度分布、非透明覆盖率与感知哈希指标。
struct VisualImageMetrics: Codable, Equatable, Sendable {
  let width: Int
  let height: Int
  let meanLuminance: Double
  let luminanceStdDev: Double
  let nonTransparentPixelRatio: Double
  let dHash: UInt64

  var dHashHex: String { String(format: "%016llx", dHash) }
}

/// 结构化视觉回归报告中的单幅截图分析记录。
struct VisualRegressionImageRecord: Codable, Equatable, Sendable {
  let id: String
  let category: String
  let filename: String
  let appearance: String
  let language: String
  let pointWidth: Int
  let pointHeight: Int
  let backingScaleFactor: Double
  let metrics: VisualImageMetrics
  let dHashHex: String
}

/// 结构化视觉回归报告中的双图对比度量记录。
struct VisualRegressionComparisonRecord: Codable, Equatable, Sendable {
  let id: String
  let kind: String
  let lhsFilename: String
  let rhsFilename: String
  let hammingDistance: Int
  let pixelDiffRatio: Double
  let luminanceDelta: Double
}

/// 汇总视觉回归全部图像指标与成对比对结果的 JSON 报告模型。
struct VisualRegressionReport: Codable, Equatable, Sendable {
  let schemaVersion: Int
  let generatedAtISO8601: String
  let totalImages: Int
  let totalComparisons: Int
  let images: [VisualRegressionImageRecord]
  let comparisons: [VisualRegressionComparisonRecord]
}

/// 纯位图与 PNG 视觉回归分析工具，负责像素指标计算、差异度比对与报告输出。
struct VisualRegressionAnalyzer: Sendable {
  static let reportFilename = "visual-regression-report.json"  // 视觉回归结构化报告文件名
  static let reportSchemaVersion = 1  // 视觉回归报告协议版本号
  static let dHashGridWidth = 9  // 感知差分哈希水平下采样像素宽度
  static let dHashGridHeight = 8  // 感知差分哈希垂直下采样像素高度
  static let rgbaBytesPerPixel = 4  // 标准 RGBA8 位图单像素占用字节数
  static let bitsPerChannel = 8  // 位图单色彩通道位深
  static let channelNormalizationScale = 255.0  // 八位像素通道归一化除数
  static let redLuminanceWeight = 0.2126  // 红色通道相对亮度加权系数
  static let greenLuminanceWeight = 0.7152  // 绿色通道相对亮度加权系数
  static let blueLuminanceWeight = 0.0722  // 蓝色通道相对亮度加权系数

  /// 从磁盘 PNG 文件路径加载原始 CoreGraphics 图像对象。
  static func loadCGImage(from url: URL) throws -> CGImage {
    guard let imageSource = CGImageSourceCreateWithURL(url as CFURL, nil) else {
      throw VisualRegressionAnalyzerError.imageSourceCreationFailed(url.path)
    }
    guard let cgImage = CGImageSourceCreateImageAtIndex(imageSource, 0, nil) else {
      throw VisualRegressionAnalyzerError.imageDecodeFailed(url.path)
    }
    return cgImage
  }

  /// 从磁盘 PNG 文件加载图像并计算完整视觉像素质量指标。
  static func analyze(pngURL url: URL) throws -> VisualImageMetrics {
    let image = try loadCGImage(from: url)
    return try analyze(image: image)
  }

  /// 对已解码的 CoreGraphics 图像执行像素采样并计算视觉回归指标。
  static func analyze(image: CGImage) throws -> VisualImageMetrics {
    let width = image.width
    let height = image.height
    guard width > 0, height > 0 else {
      throw VisualRegressionAnalyzerError.invalidImageDimensions(width: width, height: height)
    }

    let rgbaBytes = try extractRGBABytes(from: image)
    let pixelCount = width * height
    let stats = computeLuminanceAndAlphaStats(rgbaBytes: rgbaBytes, pixelCount: pixelCount)
    let hash = try computeDHash(for: image)

    return VisualImageMetrics(
      width: width,
      height: height,
      meanLuminance: stats.mean,
      luminanceStdDev: stats.stdDev,
      nonTransparentPixelRatio: stats.nonTransparentRatio,
      dHash: hash
    )
  }

  /// 计算两个 64 位感知差分哈希值之间的汉明距离。
  static func hammingDistance(_ lhs: UInt64, _ rhs: UInt64) -> Int {
    (lhs ^ rhs).nonzeroBitCount
  }

  /// 计算两幅 PNG 图像文件的逐像素差异率。
  static func pixelDiffRatio(
    lhsURL: URL,
    rhsURL: URL,
    channelThreshold: UInt8 = 0
  ) throws -> Double {
    let lhsImage = try loadCGImage(from: lhsURL)
    let rhsImage = try loadCGImage(from: rhsURL)
    return try pixelDiffRatio(
      lhs: lhsImage,
      rhs: rhsImage,
      channelThreshold: channelThreshold
    )
  }

  /// 计算两幅同尺寸 CoreGraphics 图像的逐像素差异率。
  static func pixelDiffRatio(
    lhs: CGImage,
    rhs: CGImage,
    channelThreshold: UInt8 = 0
  ) throws -> Double {
    guard lhs.width == rhs.width, lhs.height == rhs.height else {
      throw VisualRegressionAnalyzerError.dimensionMismatch(
        lhsWidth: lhs.width,
        lhsHeight: lhs.height,
        rhsWidth: rhs.width,
        rhsHeight: rhs.height
      )
    }
    guard lhs.width > 0, lhs.height > 0 else {
      throw VisualRegressionAnalyzerError.invalidImageDimensions(
        width: lhs.width,
        height: lhs.height
      )
    }

    let lhsBytes = try extractRGBABytes(from: lhs)
    let rhsBytes = try extractRGBABytes(from: rhs)
    let pixelCount = lhs.width * lhs.height
    return computeByteDiffRatio(
      lhsBytes: lhsBytes,
      rhsBytes: rhsBytes,
      pixelCount: pixelCount,
      channelThreshold: Int(channelThreshold)
    )
  }

  /// 将视觉回归分析报告序列化为格式化 JSON 并写入目标目录。
  static func writeReport(
    _ report: VisualRegressionReport,
    to directory: URL,
    filename: String = reportFilename
  ) throws -> URL {
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    let encodedData = try encoder.encode(report)
    let destination = directory.appendingPathComponent(filename)
    try encodedData.write(to: destination, options: .atomic)
    return destination
  }

  /// 将输入图像光栅化为标准 RGBA8 字节数组用于亮度与像素差异统计。
  private static func extractRGBABytes(from image: CGImage) throws -> [UInt8] {
    let width = image.width
    let height = image.height
    let bytesPerRow = width * rgbaBytesPerPixel
    let totalBytes = bytesPerRow * height
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bitmapInfo =
      CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue

    var bytes = [UInt8](repeating: 0, count: totalBytes)
    let rendered = bytes.withUnsafeMutableBytes { rawBuffer -> Bool in
      guard let baseAddress = rawBuffer.baseAddress else { return false }
      guard
        let context = CGContext(
          data: baseAddress,
          width: width,
          height: height,
          bitsPerComponent: bitsPerChannel,
          bytesPerRow: bytesPerRow,
          space: colorSpace,
          bitmapInfo: bitmapInfo
        )
      else {
        return false
      }
      context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
      return true
    }

    guard rendered else {
      throw VisualRegressionAnalyzerError.bitmapContextCreationFailed(width: width, height: height)
    }
    return bytes
  }

  /// 将图像下采样至 9×8 灰度网格并计算 64 位感知差分哈希。
  private static func computeDHash(for image: CGImage) throws -> UInt64 {
    let width = dHashGridWidth
    let height = dHashGridHeight
    let colorSpace = CGColorSpaceCreateDeviceGray()
    let bitmapInfo = CGImageAlphaInfo.none.rawValue

    var grayPixels = [UInt8](repeating: 0, count: width * height)
    let rendered = grayPixels.withUnsafeMutableBytes { rawBuffer -> Bool in
      guard let baseAddress = rawBuffer.baseAddress else { return false }
      guard
        let context = CGContext(
          data: baseAddress,
          width: width,
          height: height,
          bitsPerComponent: bitsPerChannel,
          bytesPerRow: width,
          space: colorSpace,
          bitmapInfo: bitmapInfo
        )
      else {
        return false
      }
      context.interpolationQuality = .high
      context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
      return true
    }

    guard rendered else {
      throw VisualRegressionAnalyzerError.bitmapContextCreationFailed(width: width, height: height)
    }

    var hash: UInt64 = 0
    var bitIndex: UInt64 = 0
    for row in 0..<height {
      let rowOffset = row * width
      for col in 0..<(width - 1) {
        if grayPixels[rowOffset + col] > grayPixels[rowOffset + col + 1] {
          hash |= (1 << bitIndex)
        }
        bitIndex += 1
      }
    }
    return hash
  }

  /// 遍历 RGBA8 字节缓冲计算平均相对亮度、亮度标准差与非透明像素比例。
  private static func computeLuminanceAndAlphaStats(
    rgbaBytes: [UInt8],
    pixelCount: Int
  ) -> (mean: Double, stdDev: Double, nonTransparentRatio: Double) {
    guard pixelCount > 0 else { return (0, 0, 0) }
    let invScale = 1.0 / channelNormalizationScale
    let redWeight = redLuminanceWeight * invScale
    let greenWeight = greenLuminanceWeight * invScale
    let blueWeight = blueLuminanceWeight * invScale

    var sum = 0.0
    var sumSquared = 0.0
    var nonTransparentCount = 0

    rgbaBytes.withUnsafeBufferPointer { buffer in
      for pixelIndex in 0..<pixelCount {
        let offset = pixelIndex &* rgbaBytesPerPixel
        let luminance =
          redWeight * Double(buffer[offset])
          + greenWeight * Double(buffer[offset &+ 1])
          + blueWeight * Double(buffer[offset &+ 2])
        sum += luminance
        sumSquared += luminance * luminance
        if buffer[offset &+ 3] > 0 {
          nonTransparentCount &+= 1
        }
      }
    }

    let count = Double(pixelCount)
    let mean = sum / count
    let variance = max(0.0, (sumSquared / count) - (mean * mean))
    return (mean, sqrt(variance), Double(nonTransparentCount) / count)
  }

  /// 逐像素比较两个等长 RGBA8 字节缓冲并返回差异像素占比。
  private static func computeByteDiffRatio(
    lhsBytes: [UInt8],
    rhsBytes: [UInt8],
    pixelCount: Int,
    channelThreshold: Int
  ) -> Double {
    guard pixelCount > 0 else { return 0.0 }
    var differingPixels = 0

    lhsBytes.withUnsafeBufferPointer { lhsBuffer in
      rhsBytes.withUnsafeBufferPointer { rhsBuffer in
        for pixelIndex in 0..<pixelCount {
          let offset = pixelIndex &* rgbaBytesPerPixel
          if channelThreshold == 0 {
            let differs =
              lhsBuffer[offset] != rhsBuffer[offset]
              || lhsBuffer[offset &+ 1] != rhsBuffer[offset &+ 1]
              || lhsBuffer[offset &+ 2] != rhsBuffer[offset &+ 2]
              || lhsBuffer[offset &+ 3] != rhsBuffer[offset &+ 3]
            if differs {
              differingPixels &+= 1
            }
          } else {
            let differs =
              abs(Int(lhsBuffer[offset]) - Int(rhsBuffer[offset])) > channelThreshold
              || abs(Int(lhsBuffer[offset &+ 1]) - Int(rhsBuffer[offset &+ 1])) > channelThreshold
              || abs(Int(lhsBuffer[offset &+ 2]) - Int(rhsBuffer[offset &+ 2])) > channelThreshold
              || abs(Int(lhsBuffer[offset &+ 3]) - Int(rhsBuffer[offset &+ 3])) > channelThreshold
            if differs {
              differingPixels &+= 1
            }
          }
        }
      }
    }

    return Double(differingPixels) / Double(pixelCount)
  }
}

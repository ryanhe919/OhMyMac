// 基于 ImageIO 生成安全受限（≤512px、≤150KB、拒绝符号链接与超限大文件）的相似图片 JPEG 缩略图。

import CoreGraphics
import Darwin
import Foundation
import ImageIO
import UniformTypeIdentifiers

/// 提供面向相似照片可选 AI 视觉复核的安全缩略图生成与体积限制编码器。
public enum AIImageThumbnailEncoder {
  public static let maxPixelSize = 512  // 缩略图最大允许边长像素数
  public static let jpegCompressionQuality = 0.65  // 首选 JPEG 有损压缩质量系数
  public static let fallbackCompressionQuality = 0.45  // 超过体积阈值时的二级降质压缩系数
  public static let maxInputFileBytes: UInt64 = 104_857_600  // 允许读取的原始图片文件最大体积（100 MiB）
  public static let maxOutputJPEGBytes = 153_600  // 允许输出的缩略图 JPEG 最大字节数（150 KB）

  /// 从本地文件路径安全生成受限尺寸与体积的 JPEG 缩略图字节流。
  public static func encodeThumbnailJPEG(atPath path: String) -> Data? {
    let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return nil }
    return encodeThumbnailJPEG(at: URL(fileURLWithPath: trimmed))
  }

  /// 校验目标 URL 为非符号链接常规图片文件并生成最大 512px 且 ≤150KB 的 JPEG 缩略图。
  public static func encodeThumbnailJPEG(at url: URL) -> Data? {
    guard url.isFileURL, isSafeRegularImageFile(at: url) else {
      return nil
    }
    let sourceOptions: [CFString: Any] = [
      kCGImageSourceShouldCache: false,
      kCGImageSourceShouldAllowFloat: false,
    ]
    guard let source = CGImageSourceCreateWithURL(url as CFURL, sourceOptions as CFDictionary)
    else {
      return nil
    }
    guard let typeIdentifier = CGImageSourceGetType(source) as String?,
      let utType = UTType(typeIdentifier),
      utType.conforms(to: .image)
    else {
      return nil
    }
    let thumbnailOptions: [CFString: Any] = [
      kCGImageSourceCreateThumbnailFromImageAlways: true,
      kCGImageSourceCreateThumbnailWithTransform: true,
      kCGImageSourceShouldCacheImmediately: false,
      kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
    ]
    guard
      let thumbnail = CGImageSourceCreateThumbnailAtIndex(
        source,
        0,
        thumbnailOptions as CFDictionary
      )
    else {
      return nil
    }
    if let primary = encodeJPEG(thumbnail, quality: jpegCompressionQuality),
      primary.count <= maxOutputJPEGBytes
    {
      return primary
    }
    if let secondary = encodeJPEG(thumbnail, quality: fallbackCompressionQuality),
      secondary.count <= maxOutputJPEGBytes
    {
      return secondary
    }
    return nil
  }

  /// 使用 lstat 严格拒绝符号链接、目录、设备节点及超过 100 MiB 的输入文件。
  private static func isSafeRegularImageFile(at url: URL) -> Bool {
    var st = stat()
    let path = url.path
    guard Darwin.lstat(path, &st) == 0 else { return false }
    let fileType = st.st_mode & S_IFMT
    guard fileType == S_IFREG else { return false }
    guard st.st_size > 0, UInt64(st.st_size) <= maxInputFileBytes else { return false }
    return true
  }

  /// 将 CGImage 以指定有损质量系数编码为不含原图冗余元数据的 JPEG 字节流。
  private static func encodeJPEG(_ image: CGImage, quality: Double) -> Data? {
    let buffer = NSMutableData()
    guard
      let destination = CGImageDestinationCreateWithData(
        buffer as CFMutableData,
        UTType.jpeg.identifier as CFString,
        1,
        nil
      )
    else {
      return nil
    }
    let properties: [CFString: Any] = [
      kCGImageDestinationLossyCompressionQuality: quality
    ]
    CGImageDestinationAddImage(destination, image, properties as CFDictionary)
    guard CGImageDestinationFinalize(destination) else { return nil }
    let data = buffer as Data
    return data.isEmpty ? nil : data
  }
}

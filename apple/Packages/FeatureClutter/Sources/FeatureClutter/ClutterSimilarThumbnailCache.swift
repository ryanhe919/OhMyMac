// 提供面向相似图片卡片与高清对比面板的后台按需下采样缩略图缓存与确定性预览占位组件。

import AppKit
import CoreGraphics
import ImageIO
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 维护按路径与目标边长索引的线程安全有界缩略图缓存，严禁在主线程解码原图。
final class ClutterSimilarThumbnailCache: @unchecked Sendable {
  static let shared = ClutterSimilarThumbnailCache()  // 全局共享的相似图片缩略图内存缓存单例
  private static let cacheCountLimit = 240  // 缩略图缓存最多保留的图像条目数量上限

  private let cache: NSCache<NSString, NSImage>

  /// 初始化带有容量上限的缩略图缓存实例。
  private init() {
    let storage = NSCache<NSString, NSImage>()
    storage.countLimit = Self.cacheCountLimit
    self.cache = storage
  }

  /// 命中时立即返回缓存中的已下采样缩略图图像。
  func cachedThumbnail(for path: String, maxPixelSize: Int) -> NSImage? {
    cache.object(forKey: cacheKey(path: path, maxPixelSize: maxPixelSize))
  }

  /// 在后台工作线程使用 ImageIO 按指定上限边长解码本地图片缩略图并写入缓存。
  func loadThumbnail(for path: String, maxPixelSize: Int) async -> NSImage? {
    let key = cacheKey(path: path, maxPixelSize: maxPixelSize)
    if let existing = cache.object(forKey: key) {
      return existing
    }
    guard path.hasPrefix("/"), FileManager.default.fileExists(atPath: path) else {
      return nil
    }
    let decoded: CGImage? = await Task.detached(priority: .utility) {
      Self.decodeThumbnailCGImage(atPath: path, maxPixelSize: maxPixelSize)
    }.value
    guard let cgImage = decoded else { return nil }
    let image = NSImage(
      cgImage: cgImage, size: NSSize(width: cgImage.width, height: cgImage.height))
    cache.setObject(image, forKey: key)
    return image
  }

  /// 使用 ImageIO 缩略图 API 高效解码方向校正后的下采样位图。
  private static func decodeThumbnailCGImage(atPath path: String, maxPixelSize: Int) -> CGImage? {
    autoreleasepool {
      let url = URL(fileURLWithPath: path)
      guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else {
        return nil
      }
      let options: [CFString: Any] = [
        kCGImageSourceCreateThumbnailFromImageAlways: true,
        kCGImageSourceCreateThumbnailWithTransform: true,
        kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
      ]
      return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
    }
  }

  /// 构造结合规范文件路径与像素上限的唯一缓存键。
  private func cacheKey(path: String, maxPixelSize: Int) -> NSString {
    "\(path)#\(maxPixelSize)" as NSString
  }
}

/// 异步渲染本地照片下采样缩略图，并在模拟预览或离线样本场景呈现确定性艺术摄影渐变占位画面。
struct SimilarPhotoThumbnailView: View {
  let photo: SimilarPhotoItem
  let maxPixelSize: Int
  let cornerRadius: CGFloat

  @State private var loadedImage: NSImage?

  /// 初始化相似照片缩略图展示组件。
  init(photo: SimilarPhotoItem, maxPixelSize: Int = 320, cornerRadius: CGFloat = 10) {
    self.photo = photo
    self.maxPixelSize = maxPixelSize
    self.cornerRadius = cornerRadius
    let cached = ClutterSimilarThumbnailCache.shared.cachedThumbnail(
      for: photo.path,
      maxPixelSize: maxPixelSize
    )
    self._loadedImage = State(initialValue: cached)
  }

  var body: some View {
    ZStack {
      if let loadedImage {
        Image(nsImage: loadedImage)
          .resizable()
          .aspectRatio(contentMode: .fill)
      } else {
        syntheticPreviewArtwork
      }
    }
    .clipped()
    .clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
    .task(id: "\(photo.path)#\(maxPixelSize)") {
      if let cached = ClutterSimilarThumbnailCache.shared.cachedThumbnail(
        for: photo.path,
        maxPixelSize: maxPixelSize
      ) {
        loadedImage = cached
        return
      }
      loadedImage = await ClutterSimilarThumbnailCache.shared.loadThumbnail(
        for: photo.path,
        maxPixelSize: maxPixelSize
      )
    }
  }

  private var syntheticPreviewArtwork: some View {
    let palette = artworkPalette(for: photo)
    return ZStack {
      LinearGradient(
        colors: palette,
        startPoint: .topLeading,
        endPoint: .bottomTrailing
      )

      GeometryReader { proxy in
        let w = proxy.size.width
        let h = proxy.size.height
        Circle()
          .fill(Color.white.opacity(photo.isGroupPrimary ? 0.34 : 0.22))
          .frame(width: min(w, h) * 0.34, height: min(w, h) * 0.34)
          .offset(x: w * 0.16, y: h * 0.14)
          .blur(radius: photo.isGroupPrimary ? 1.0 : 3.5)

        Path { path in
          path.move(to: CGPoint(x: 0, y: h * 0.72))
          path.addLine(to: CGPoint(x: w * 0.34, y: h * 0.44))
          path.addLine(to: CGPoint(x: w * 0.62, y: h * 0.64))
          path.addLine(to: CGPoint(x: w * 0.84, y: h * 0.38))
          path.addLine(to: CGPoint(x: w, y: h * 0.56))
          path.addLine(to: CGPoint(x: w, y: h))
          path.addLine(to: CGPoint(x: 0, y: h))
          path.closeSubpath()
        }
        .fill(Color.black.opacity(photo.isGroupPrimary ? 0.26 : 0.20))
      }

      Image(systemName: photo.isGroupPrimary ? "photo.fill" : "photo")
        .font(.system(size: maxPixelSize > 500 ? 28 : 18, weight: .medium))
        .foregroundStyle(Color.white.opacity(0.65))
    }
  }

  /// 根据照片路径关键词与主副状态返回确定性摄影色调渐变组合。
  private func artworkPalette(for item: SimilarPhotoItem) -> [Color] {
    let lower = item.fileName.lowercased()
    if lower.contains("dsc") || lower.contains("studio") {
      return [Theme.storeIndigo.opacity(0.85), Theme.caskViolet.opacity(0.75)]
    }
    if lower.contains("latte") || lower.contains("cafe") {
      return [Theme.brewAmber.opacity(0.85), Theme.dangerCoral.opacity(0.70)]
    }
    return [Theme.accentBlue.opacity(0.85), Theme.safeEmerald.opacity(0.72)]
  }
}

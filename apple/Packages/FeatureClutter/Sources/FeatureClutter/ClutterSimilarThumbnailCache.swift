// 提供带并发上限、64MB 字节成本配额与协作取消支持的相似图片后台下采样缩略图缓存及预览组件。

import AppKit
import CoreGraphics
import ImageIO
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 限制同时执行的 ImageIO 缩略图解码并发数并支持安全协作取消的轻量并发信号量执行器。
private actor ThumbnailDecodeLimiter {
  private let maxConcurrent: Int
  private var activeCount = 0
  private var waiters: [(id: UUID, continuation: CheckedContinuation<Void, Error>)] = []

  /// 初始化指定最大并发解码槽位数量的限流执行器。
  init(maxConcurrent: Int) {
    self.maxConcurrent = maxConcurrent
  }

  /// 申请一个并发解码槽位并在任务取消时立即唤醒清理等待队列。
  func acquire() async throws {
    try Task.checkCancellation()
    if activeCount < maxConcurrent {
      activeCount += 1
      return
    }
    let waiterID = UUID()
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        waiters.append((id: waiterID, continuation: continuation))
      }
    } onCancel: {
      Task {
        await self.cancelWaiter(id: waiterID)
      }
    }
  }

  /// 归还一个已占用的解码槽位并按先进先出唤醒下一位等待者。
  func release() {
    if !waiters.isEmpty {
      let next = waiters.removeFirst()
      next.continuation.resume()
    } else {
      activeCount = max(0, activeCount - 1)
    }
  }

  /// 将被取消的等待任务移出队列并抛出取消错误以防止槽位泄漏。
  private func cancelWaiter(id: UUID) {
    guard let idx = waiters.firstIndex(where: { $0.id == id }) else { return }
    let removed = waiters.remove(at: idx)
    removed.continuation.resume(throwing: CancellationError())
  }
}

/// 维护按路径与目标边长索引的线程安全有界字节成本缩略图缓存，严禁在主线程触碰磁盘或解码原图。
final class ClutterSimilarThumbnailCache: @unchecked Sendable {
  static let shared = ClutterSimilarThumbnailCache()  // 全局共享的相似图片缩略图内存缓存单例
  private static let cacheCountLimit = 240  // 缩略图缓存最多保留的图像条目数量上限
  private static let cacheByteCostLimit = 64 * 1024 * 1024  // 缩略图缓存允许占用的最大解码字节配额（64 MB）
  private static let maxConcurrentDecodes = 6  // 同时执行的后台 ImageIO 缩略图解码任务上限

  private let cache: NSCache<NSString, NSImage>
  private let limiter = ThumbnailDecodeLimiter(maxConcurrent: maxConcurrentDecodes)
  private let keysLock = NSLock()
  private var keysByNormalizedPath: [String: Set<String>] = [:]
  private var cacheGeneration: UInt64 = 0

  /// 初始化带有数量上限与 64 MB 字节成本配额的缩略图缓存实例。
  init() {
    let storage = NSCache<NSString, NSImage>()
    storage.countLimit = Self.cacheCountLimit
    storage.totalCostLimit = Self.cacheByteCostLimit
    self.cache = storage
  }

  /// 命中时立即返回缓存中的已下采样缩略图图像。
  func cachedThumbnail(for path: String, maxPixelSize: Int) -> NSImage? {
    cache.object(forKey: cacheKey(path: path, maxPixelSize: maxPixelSize) as NSString)
  }

  /// 立即淘汰指定路径及其子目录下全部尺寸的已缓存缩略图条目并递增失效代际。
  func invalidate<S: Sequence>(paths: S) where S.Element == String {
    let normalizedTargets = WorkspacePathMatcher.normalizeSet(paths)
    guard !normalizedTargets.isEmpty else { return }
    let keysToRemove: [String] = keysLock.withLock {
      cacheGeneration &+= 1
      let matchedPaths = keysByNormalizedPath.keys.filter { candidate in
        WorkspacePathMatcher.matches(candidate, against: normalizedTargets)
      }
      var collected: [String] = []
      for path in matchedPaths {
        if let keys = keysByNormalizedPath.removeValue(forKey: path) {
          collected.append(contentsOf: keys)
        }
      }
      return collected
    }
    for key in keysToRemove {
      cache.removeObject(forKey: key as NSString)
    }
  }

  /// 清空全部已缓存的相似图片缩略图、路径键索引并递增失效代际。
  func clearAll() {
    keysLock.withLock {
      cacheGeneration &+= 1
      keysByNormalizedPath.removeAll()
    }
    cache.removeAllObjects()
  }

  /// 在并发限流与协作取消保护下脱离主线程校验并解码本地图片缩略图，按字节成本写入缓存。
  nonisolated func loadThumbnail(for path: String, maxPixelSize: Int) async -> NSImage? {
    let normalizedPath = normalizedKeyPath(path)
    let key = "\(normalizedPath)#\(maxPixelSize)"
    if let existing = cache.object(forKey: key as NSString) {
      return existing
    }
    guard path.hasPrefix("/") else { return nil }
    let startGen = keysLock.withLock { cacheGeneration }
    do {
      try await limiter.acquire()
    } catch {
      return nil
    }
    defer {
      Task { await limiter.release() }
    }
    guard !Task.isCancelled else { return nil }
    if let existing = cache.object(forKey: key as NSString) {
      return existing
    }
    guard let cgImage = Self.decodeThumbnailCGImage(atPath: path, maxPixelSize: maxPixelSize) else {
      return nil
    }
    guard !Task.isCancelled else { return nil }
    let image = NSImage(
      cgImage: cgImage,
      size: NSSize(width: cgImage.width, height: cgImage.height)
    )
    let cost = max(1, cgImage.bytesPerRow * cgImage.height)
    let shouldStore = keysLock.withLock { () -> Bool in
      guard cacheGeneration == startGen else { return false }
      keysByNormalizedPath[normalizedPath, default: []].insert(key)
      return true
    }
    if shouldStore {
      cache.setObject(image, forKey: key as NSString, cost: cost)
    }
    return image
  }

  /// 在后台工作线程校验路径存在并通过 ImageIO 缩略图 API 高效解码方向校正后的下采样位图。
  private static func decodeThumbnailCGImage(atPath path: String, maxPixelSize: Int) -> CGImage? {
    autoreleasepool {
      guard FileManager.default.fileExists(atPath: path) else { return nil }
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

  /// 统一规范化缩略图索引路径以确保跨前缀路径共享缓存键并精确失效。
  private func normalizedKeyPath(_ path: String) -> String {
    let normalized = WorkspacePathMatcher.normalize(path)
    return normalized.isEmpty ? path : normalized
  }

  /// 构造结合规范文件路径与像素上限的唯一缓存键。
  private func cacheKey(path: String, maxPixelSize: Int) -> String {
    "\(normalizedKeyPath(path))#\(maxPixelSize)"
  }
}

/// 异步渲染本地照片下采样缩略图，路径切换时立即清空陈旧缓存帧并在离线样本场景呈现确定性占位画面。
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
    .task(id: "\(photo.path)#\(photo.modifiedEpochSecs)#\(photo.sizeBytes)#\(maxPixelSize)") {
      if let cached = ClutterSimilarThumbnailCache.shared.cachedThumbnail(
        for: photo.path,
        maxPixelSize: maxPixelSize
      ) {
        loadedImage = cached
        return
      }
      loadedImage = nil
      let decoded = await ClutterSimilarThumbnailCache.shared.loadThumbnail(
        for: photo.path,
        maxPixelSize: maxPixelSize
      )
      guard !Task.isCancelled else { return }
      loadedImage = decoded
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
